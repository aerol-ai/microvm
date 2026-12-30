package api

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	apiv1 "github.com/aerol-ai/microvm/pkg/api/v1"
	"github.com/aerol-ai/microvm/pkg/backupwire"
)

// sizedBackupCluster is a server whose Raft copy is a snapshot of size
// bytes of random data, which gzip cannot shrink. One backup at a time,
// as the cluster holds it.
type sizedBackupCluster struct {
	*cluster.Noop
	mu   sync.Mutex
	held bool
	size int
}

func (c *sizedBackupCluster) BeginBackup() (cluster.BackupRun, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.held {
		return nil, cluster.ErrBackupRunning
	}
	c.held = true
	return &sizedBackupRun{c: c}, nil
}

func (c *sizedBackupCluster) setSize(n int) {
	c.mu.Lock()
	c.size = n
	c.mu.Unlock()
}

type sizedBackupRun struct {
	c    *sizedBackupCluster
	once sync.Once
}

func (r *sizedBackupRun) End() {
	r.once.Do(func() {
		r.c.mu.Lock()
		r.c.held = false
		r.c.mu.Unlock()
	})
}

func (r *sizedBackupRun) BackupRaft(_ context.Context, dir string) (cluster.RaftBackup, error) {
	r.c.mu.Lock()
	size := r.c.size
	r.c.mu.Unlock()
	snap := filepath.Join(dir, "snapshots", "4-90-1")
	if err := os.MkdirAll(snap, 0o700); err != nil {
		return cluster.RaftBackup{}, err
	}
	data := make([]byte, size)
	_, _ = rand.Read(data)
	return cluster.RaftBackup{SnapshotIndex: 90, SnapshotTerm: 4}, os.WriteFile(filepath.Join(snap, "state.bin"), data, 0o600)
}

// lockedBuffer is a log the server's goroutines write while the test reads.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// outcomes is the backup records' outcomes, oldest first.
func (b *lockedBuffer) outcomes() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for _, line := range bytes.Split(bytes.TrimSpace(b.buf.Bytes()), []byte("\n")) {
		var rec map[string]any
		if json.Unmarshal(line, &rec) == nil && rec["msg"] == "cluster: online backup" {
			out = append(out, fmt.Sprint(rec["outcome"]))
		}
	}
	return out
}

// A caller that takes the headers and then stops reading, its connection
// still open, through the whole API server and its wrappers on a real
// listener. The server has no WriteTimeout, so only the backup route's
// own deadline ends the send: the backup is let go, and the next one runs.
// After a backup that went well, the next answer on the same kept-alive
// connection goes out: the route leaves its deadline set, and net/http
// clears it when the handler returns.
func TestBackupRouteLetsAStalledCallerGo(t *testing.T) {
	defer apiv1.SetBackupSendIdleForTest(300 * time.Millisecond)()
	root := t.TempDir()
	etc, lib := filepath.Join(root, "etc"), filepath.Join(root, "lib")
	for _, d := range []string{etc, filepath.Join(lib, "raft")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(etc, "sandboxd.env"), []byte("SB_NODE_ID=server-0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logs := &lockedBuffer{}
	logger := slog.New(slog.NewJSONHandler(logs, nil))
	svc := service.New(config.Config{
		EnableCluster: true,
		NodeID:        "server-0",
		DBPath:        filepath.Join(lib, "state.db"),
		RaftDataDir:   filepath.Join(lib, "raft"),
	}, logger, nil, nil, nil, nil, nil, nil, nil)
	t.Cleanup(svc.CloseSecretAuditSink)
	// 32 MiB: more than the socket buffers of both ends hold, so the
	// send blocks when the caller stops reading.
	c := &sizedBackupCluster{Noop: cluster.NewNoop("server-0", "", ""), size: 32 << 20}
	svc.AttachCluster(c)
	svc.SetOnlineBackupConfigDirForTest(etc)
	ts := httptest.NewServer(NewServer(logger, svc, nil, nil, config.Config{}, "pat-token", nil).Handler())
	defer ts.Close()

	conn, err := net.Dial("tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer pat-token\r\nContent-Length: 0\r\n\r\n", backupwire.Path("server-0"))
	_ = conn.SetReadDeadline(time.Now().Add(time.Minute))
	status, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || !strings.HasPrefix(status, "HTTP/1.1 200") {
		t.Fatalf("first call: %q, %v; outcomes %v", status, err, logs.outcomes())
	}
	// The caller reads no more.
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		got := logs.outcomes()
		if len(got) == 2 && got[0] == "started" && got[1] == "send failed" {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("the send to a caller that stopped reading never gave up: outcomes %v", got)
		}
	}

	c.setSize(4 << 10)
	client := ts.Client()
	call := func(method, path string) (reused bool, resp *http.Response, body []byte) {
		t.Helper()
		var info httptrace.GotConnInfo
		ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { info = i }})
		req, err := http.NewRequestWithContext(ctx, method, ts.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer pat-token")
		resp, err = client.Do(req)
		if err != nil {
			t.Fatalf("%s %s after the stalled backup (reused connection %v): %v", method, path, info.Reused, err)
		}
		defer resp.Body.Close()
		if body, err = io.ReadAll(resp.Body); err != nil {
			t.Fatalf("%s %s after the stalled backup: %v", method, path, err)
		}
		return info.Reused, resp, body
	}
	_, resp, body := call(http.MethodPost, backupwire.Path("server-0"))
	if sum := sha256.Sum256(body); resp.StatusCode != http.StatusOK || resp.Header.Get(backupwire.HeaderSHA256) != hex.EncodeToString(sum[:]) {
		t.Fatalf("a backup after the stalled one: %d: %s", resp.StatusCode, body)
	}
	// Longer than the idle time: a deadline left on the connection would
	// have passed. The next call sets no deadline of its own (any answer
	// but a backup: here the router's 404), so its answer would fail
	// there, and the client would take a new connection.
	time.Sleep(time.Second)
	reused, resp, body := call(http.MethodGet, "/no-such-route")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /no-such-route after a backup: %d: %s", resp.StatusCode, body)
	}
	if !reused {
		t.Fatal("the call after a backup took a new connection: the backup left a deadline on the kept-alive one")
	}
}
