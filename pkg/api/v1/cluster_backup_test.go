package v1

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/privmode"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/backupcrypt"
	"github.com/aerol-ai/microvm/pkg/backupwire"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
)

// backupStubCluster is a server that copies its Raft state: a small copy,
// or err. link makes it a cell that takes links.
type backupStubCluster struct {
	*cluster.Noop
	link bool
	err  error
	held bool
}

// BeginBackup holds one backup at a time, as the cluster does.
func (c *backupStubCluster) BeginBackup() (cluster.BackupRun, error) {
	if c.held {
		return nil, cluster.ErrBackupRunning
	}
	c.held = true
	return &backupStubRun{c: c}, nil
}

type backupStubRun struct{ c *backupStubCluster }

func (r *backupStubRun) BackupRaft(ctx context.Context, dir string) (cluster.RaftBackup, error) {
	return r.c.BackupRaft(ctx, dir)
}

func (r *backupStubRun) End() { r.c.held = false }

func (c *backupStubCluster) ServesLink() bool { return c.link }

func (c *backupStubCluster) BackupRaft(_ context.Context, dir string) (cluster.RaftBackup, error) {
	if c.err != nil {
		return cluster.RaftBackup{}, c.err
	}
	snap := filepath.Join(dir, "snapshots", "4-90-1")
	if err := os.MkdirAll(snap, 0o700); err != nil {
		return cluster.RaftBackup{}, err
	}
	return cluster.RaftBackup{SnapshotIndex: 90, SnapshotTerm: 4}, os.WriteFile(filepath.Join(snap, "state.bin"), []byte("snapshot"), 0o600)
}

// backupHandlers is server-0 with c as its cluster, a config folder, and
// a logger whose records land in logs.
func backupHandlers(t *testing.T, c cluster.Client, mode privmode.Mode) (*handlers, *bytes.Buffer) {
	t.Helper()
	return backupHandlersFor(t, c, mode, nil)
}

// backupHandlersFor is backupHandlers for a server whose SB_BACKUP_RECIPIENTS
// are recipients.
func backupHandlersFor(t *testing.T, c cluster.Client, mode privmode.Mode, recipients []backupcrypt.Recipient) (*handlers, *bytes.Buffer) {
	t.Helper()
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
	logs := &bytes.Buffer{}
	logger := slog.New(slog.NewJSONHandler(logs, nil))
	svc := service.New(config.Config{
		EnableCluster:    true,
		NodeID:           "server-0",
		DBPath:           filepath.Join(lib, "state.db"),
		RaftDataDir:      filepath.Join(lib, "raft"),
		PrivilegeMode:    mode,
		BackupRecipients: recipients,
	}, logger, nil, nil, nil, nil, nil, nil, nil)
	// The audit sink's writer goes before the temp folder is removed.
	t.Cleanup(svc.CloseSecretAuditSink)
	if c != nil {
		svc.AttachCluster(c)
	}
	svc.SetOnlineBackupConfigDirForTest(etc)
	return &handlers{deps: Deps{Service: svc, Logger: logger}}, logs
}

var (
	backupAdmin    = controlplane.Access{Principal: controlplane.Principal{Kind: controlplane.PrincipalToken, ID: "tok_1", Name: "Ana Admin"}}
	backupPAT      = controlplane.Access{Fleet: true, Principal: controlplane.Principal{Kind: controlplane.PrincipalOperator, ID: "pat"}}
	backupOperator = controlplane.Access{Fleet: true, Principal: controlplane.Principal{Kind: controlplane.PrincipalToken, ID: "tok_op", Name: identitywire.OperatorTokenPrefix + "cell-1"}}
)

func backupRequest(node string, a controlplane.Access, overLink bool) *http.Request {
	r := httptest.NewRequest(http.MethodPost, backupwire.Path(node), nil)
	r.SetPathValue("id", node)
	ctx := controlplane.ContextWithAccess(r.Context(), a)
	if overLink {
		ctx = cluster.ContextArrivedOverLink(ctx)
	}
	return r.WithContext(ctx)
}

// backupLog is the handler's one record of a call.
// backupLogs is the backup records in the log, oldest first.
func backupLogs(logs *bytes.Buffer) []map[string]any {
	var out []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(logs.Bytes()), []byte("\n")) {
		var rec map[string]any
		if err := json.Unmarshal(line, &rec); err == nil && rec["msg"] == "cluster: online backup" {
			out = append(out, rec)
		}
	}
	return out
}

// backupLog is the last backup record: the call's outcome.
func backupLog(t *testing.T, logs *bytes.Buffer) map[string]any {
	t.Helper()
	recs := backupLogs(logs)
	if len(recs) == 0 {
		t.Fatalf("no backup record in the log:\n%s", logs)
	}
	return recs[len(recs)-1]
}

// The named server answers with its archive. The headers carry what a
// client checks before it keeps the file, and the log records who asked
// and what left the server.
func TestClusterNodeBackupStreamsTheArchive(t *testing.T) {
	for name, tc := range map[string]struct {
		link   bool
		caller controlplane.Access
	}{
		"customer admin, flat cluster":      {caller: backupAdmin},
		"admin token, cell with links":      {link: true, caller: backupPAT},
		"operator's token, cell with links": {link: true, caller: backupOperator},
	} {
		t.Run(name, func(t *testing.T) {
			h, logs := backupHandlers(t, &backupStubCluster{Noop: cluster.NewNoop("server-0", "", ""), link: tc.link}, privmode.Single)
			rr := httptest.NewRecorder()
			h.clusterNodeBackup(rr, backupRequest("server-0", tc.caller, false))
			if rr.Code != http.StatusOK {
				t.Fatalf("status %d: %s", rr.Code, rr.Body)
			}
			sum := sha256.Sum256(rr.Body.Bytes())
			hd := rr.Header()
			if got := hd.Get(backupwire.HeaderSHA256); got != hex.EncodeToString(sum[:]) || !backupwire.ValidSHA256(got) {
				t.Fatalf("sha header %q, body's %x", got, sum)
			}
			if hd.Get("Content-Length") != strconv.Itoa(rr.Body.Len()) || hd.Get("Content-Type") != backupwire.ContentType || hd.Get("Cache-Control") != "no-store" {
				t.Errorf("headers %v", hd)
			}
			if hd.Get(backupwire.HeaderNode) != "server-0" || hd.Get(backupwire.HeaderRaftIndex) != "90" || hd.Get(backupwire.HeaderRaftTerm) != "4" {
				t.Errorf("headers %v", hd)
			}
			rec := backupLog(t, logs)
			if rec["outcome"] != "sent" || rec["node"] != "server-0" || rec["principal"] != tc.caller.Principal.ID ||
				rec["sha256"] != hex.EncodeToString(sum[:]) || rec["bytes"] != float64(rr.Body.Len()) || rec["sent"] != rec["bytes"] {
				t.Errorf("log record %v", rec)
			}
			// Before the first byte: what is about to leave, and to whom.
			if recs := backupLogs(logs); len(recs) != 2 || recs[0]["outcome"] != "started" || recs[0]["principal"] != tc.caller.Principal.ID ||
				recs[0]["sha256"] != rec["sha256"] || recs[0]["bytes"] != rec["bytes"] {
				t.Errorf("log records %v", recs)
			}
		})
	}
}

func TestClusterNodeBackupRefusals(t *testing.T) {
	stub := func(link bool, err error) *backupStubCluster {
		return &backupStubCluster{Noop: cluster.NewNoop("server-0", "", ""), link: link, err: err}
	}
	for _, tc := range []struct {
		name       string
		c          cluster.Client
		mode       privmode.Mode
		node       string
		caller     controlplane.Access
		overLink   bool
		want       int
		retryAfter string
		outcome    string
	}{
		{name: "cluster mode off", c: nil, want: http.StatusServiceUnavailable, outcome: "refused"},
		{name: "over the link", c: stub(false, nil), overLink: true, want: http.StatusForbidden, outcome: "refused"},
		{name: "customer admin on a cell with links", c: stub(true, nil), want: http.StatusForbidden, outcome: "refused"},
		{name: "another node", c: stub(false, nil), node: "server-1", want: http.StatusMisdirectedRequest, outcome: "refused"},
		{name: "not a server", c: stub(false, cluster.ErrBackupNotServer), want: http.StatusConflict, outcome: "refused"},
		{name: "privilege mode split", c: stub(false, nil), mode: privmode.Split, want: http.StatusConflict, outcome: "refused"},
		{name: "raft asks to wait", c: stub(false, cluster.ErrBackupRetry), want: http.StatusServiceUnavailable, retryAfter: backupRetryRetryAfter, outcome: "busy"},
		{name: "no room on the disk", c: stub(false, errors.Join(errors.New("staging"), service.ErrOnlineBackupNoSpace)), want: http.StatusInsufficientStorage, outcome: "refused"},
		{name: "the copy fails", c: stub(false, errors.New("disk full")), want: http.StatusInternalServerError, outcome: "failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.mode == "" {
				tc.mode = privmode.Single
			}
			if tc.node == "" {
				tc.node = "server-0"
			}
			if tc.caller.Principal.ID == "" {
				tc.caller = backupAdmin
			}
			h, logs := backupHandlers(t, tc.c, tc.mode)
			if tc.c == nil {
				h.deps.Service.ClearClusterForTest()
			}
			rr := httptest.NewRecorder()
			h.clusterNodeBackup(rr, backupRequest(tc.node, tc.caller, tc.overLink))
			if rr.Code != tc.want || rr.Header().Get("Retry-After") != tc.retryAfter {
				t.Fatalf("status %d Retry-After %q, want %d %q: %s", rr.Code, rr.Header().Get("Retry-After"), tc.want, tc.retryAfter, rr.Body)
			}
			if rr.Header().Get(backupwire.HeaderSHA256) != "" {
				t.Error("a refusal sent an archive header")
			}
			if rec := backupLog(t, logs); rec["outcome"] != tc.outcome || rec["principal"] != tc.caller.Principal.ID || rec["status"] != float64(tc.want) {
				t.Errorf("log record %v", rec)
			}
		})
	}

	// A Noop cluster is cluster mode off too, and a handler with no
	// service has nothing to back up.
	h, _ := backupHandlers(t, nil, privmode.Single)
	for _, h := range []*handlers{h, {}} {
		rr := httptest.NewRecorder()
		h.clusterNodeBackup(rr, backupRequest("server-0", backupAdmin, false))
		if rr.Code != http.StatusServiceUnavailable {
			t.Fatalf("no cluster: %d", rr.Code)
		}
	}
}

// One backup at a time: a second call while the first's archive is still
// open answers 409 with Retry-After.
func TestClusterNodeBackupOneAtATime(t *testing.T) {
	h, logs := backupHandlers(t, &backupStubCluster{Noop: cluster.NewNoop("server-0", "", "")}, privmode.Single)
	first, err := h.deps.Service.OnlineBackup(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	h.clusterNodeBackup(rr, backupRequest("server-0", backupAdmin, false))
	if rr.Code != http.StatusConflict || rr.Header().Get("Retry-After") != backupRunningRetryAfter {
		t.Fatalf("status %d Retry-After %q: %s", rr.Code, rr.Header().Get("Retry-After"), rr.Body)
	}
	if rec := backupLog(t, logs); rec["outcome"] != "busy" {
		t.Errorf("log record %v", rec)
	}
	first.Close()
	rr = httptest.NewRecorder()
	h.clusterNodeBackup(rr, backupRequest("server-0", backupAdmin, false))
	if rr.Code != http.StatusOK {
		t.Fatalf("after the first closed: %d %s", rr.Code, rr.Body)
	}
}

// failingWriter is a caller that hangs up after the headers.
type failingWriter struct{ *httptest.ResponseRecorder }

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("connection reset") }

// A caller that hangs up mid-stream gets a short body, which its SHA-256
// check refuses; the server logs what it could not send.
func TestClusterNodeBackupSendFails(t *testing.T) {
	h, logs := backupHandlers(t, &backupStubCluster{Noop: cluster.NewNoop("server-0", "", "")}, privmode.Single)
	w := failingWriter{httptest.NewRecorder()}
	h.clusterNodeBackup(w, backupRequest("server-0", backupAdmin, false))
	rec := backupLog(t, logs)
	if rec["outcome"] != "send failed" || rec["sent"] != float64(0) || rec["error"] != "connection reset" {
		t.Errorf("log record %v", rec)
	}
	if b, err := h.deps.Service.OnlineBackup(context.Background()); err != nil {
		t.Fatalf("a failed send kept the next backup out: %v", err)
	} else {
		b.Close()
	}
}

func TestLinkCellBackupCaller(t *testing.T) {
	for _, tc := range []struct {
		a    controlplane.Access
		want bool
	}{
		{backupPAT, true},
		{backupOperator, true},
		{backupAdmin, false},
		// The operator's name on a token that is not the fleet's.
		{controlplane.Access{Principal: backupOperator.Principal}, false},
		{controlplane.Access{Principal: controlplane.Principal{Kind: controlplane.PrincipalNode, ID: "server-1"}, NodeRole: controlplane.NodeRoleServer}, false},
		{controlplane.Access{Principal: controlplane.Principal{Kind: controlplane.PrincipalFleetTicket, ID: "t"}}, false},
		{controlplane.Access{Principal: controlplane.Principal{Kind: controlplane.PrincipalOIDC, ID: "oidc:a"}}, false},
	} {
		if got := linkCellBackupCaller(tc.a); got != tc.want {
			t.Errorf("%+v: %v, want %v", tc.a.Principal, got, tc.want)
		}
	}
}

// deadlineWriter records the write deadlines sendBackup sets, as the
// server's connection would take them.
type deadlineWriter struct {
	*httptest.ResponseRecorder
	deadlines   []time.Time
	deadlineErr error
	flushErr    error
}

func (w *deadlineWriter) SetWriteDeadline(t time.Time) error {
	w.deadlines = append(w.deadlines, t)
	return w.deadlineErr
}

func (w *deadlineWriter) FlushError() error { return w.flushErr }

// brokenArchive gives n bytes, then err.
type brokenArchive struct {
	n   int
	err error
}

func (r *brokenArchive) Read(p []byte) (int, error) {
	if r.n == 0 {
		return 0, r.err
	}
	k := min(r.n, len(p))
	r.n -= k
	return k, nil
}

// Each part of the archive goes under a fresh deadline. The last one is
// left set, to bound the flush; net/http clears it when the handler
// returns (TestBackupRouteLetsAStalledCallerGo in pkg/api).
func TestSendBackupDeadlines(t *testing.T) {
	restore := SetBackupSendIdleForTest(90 * time.Second)
	defer func() {
		if restore(); backupSendIdle != 2*time.Minute {
			t.Errorf("the idle time after the test is %v, want 2m", backupSendIdle)
		}
	}()
	body := bytes.Repeat([]byte("a"), 2*backupSendChunk+5)
	w := &deadlineWriter{ResponseRecorder: httptest.NewRecorder()}
	start := time.Now()
	sent, err := sendBackup(w, bytes.NewReader(body))
	if err != nil || sent != int64(len(body)) || !bytes.Equal(w.Body.Bytes(), body) {
		t.Fatalf("sent %d of %d: %v", sent, len(body), err)
	}
	if len(w.deadlines) != 3 {
		t.Fatalf("deadlines %v, want one per part", w.deadlines)
	}
	for _, d := range w.deadlines {
		if d.Before(start.Add(backupSendIdle)) || d.After(time.Now().Add(backupSendIdle)) {
			t.Errorf("deadline %v is not %v after its part began", d, backupSendIdle)
		}
	}

	for name, tc := range map[string]struct {
		w        *deadlineWriter
		r        io.Reader
		sent     int64
		contains string
	}{
		"the deadline cannot be set": {w: &deadlineWriter{deadlineErr: errors.New("conn closed")}, r: bytes.NewReader(body), contains: "conn closed"},
		"the archive cannot be read": {w: &deadlineWriter{}, r: &brokenArchive{n: backupSendChunk + 3, err: errors.New("bad sector")}, sent: backupSendChunk + 3, contains: "bad sector"},
		"the last bytes do not go":   {w: &deadlineWriter{flushErr: errors.New("i/o timeout")}, r: bytes.NewReader(body), sent: int64(len(body)), contains: "i/o timeout"},
	} {
		tc.w.ResponseRecorder = httptest.NewRecorder()
		sent, err := sendBackup(tc.w, tc.r)
		if err == nil || !strings.Contains(err.Error(), tc.contains) || sent != tc.sent {
			t.Errorf("%s: sent %d, %v; want %d and %q", name, sent, err, tc.sent, tc.contains)
		}
	}
}

// A server with SB_BACKUP_RECIPIENTS sends the encrypted archive (#2667):
// the format and recipients headers say so, the type is no longer gzip,
// and the SHA-256 is of the bytes sent. A plain server says tar.gz.
func TestClusterNodeBackupSendsTheFormat(t *testing.T) {
	cust, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	rs, err := backupcrypt.ParseRecipients("customer=" + cust.Recipient().String())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		recipients  []backupcrypt.Recipient
		format      string
		contentType string
		recipHeader string
	}{
		{name: "plain", format: backupwire.FormatPlain, contentType: backupwire.ContentType},
		{name: "encrypted", recipients: rs, format: backupwire.FormatEncrypted, contentType: backupwire.ContentTypeEncrypted, recipHeader: backupcrypt.Describe(rs)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, logs := backupHandlersFor(t, &backupStubCluster{Noop: cluster.NewNoop("server-0", "", "")}, privmode.Single, tc.recipients)
			rr := httptest.NewRecorder()
			h.clusterNodeBackup(rr, backupRequest("server-0", backupAdmin, false))
			if rr.Code != http.StatusOK {
				t.Fatalf("status %d: %s", rr.Code, rr.Body)
			}
			hd := rr.Header()
			if backupwire.FormatOf(hd) != tc.format || hd.Get("Content-Type") != tc.contentType || hd.Get(backupwire.HeaderRecipients) != tc.recipHeader {
				t.Fatalf("headers %v", hd)
			}
			sum := sha256.Sum256(rr.Body.Bytes())
			if hd.Get(backupwire.HeaderSHA256) != hex.EncodeToString(sum[:]) {
				t.Fatal("the SHA-256 is not of the bytes sent")
			}
			// The fingerprints, on every backup: what it was encrypted for.
			if recs := backupLogs(logs); len(recs) != 2 || recs[0]["format"] != tc.format || recs[0]["recipients"] != tc.recipHeader {
				t.Fatalf("log records %v", recs)
			}
			var ids []age.Identity
			if tc.recipients != nil {
				ids = []age.Identity{cust}
			}
			_, got, err := backupcrypt.Open(bytes.NewReader(rr.Body.Bytes()), ids)
			if err != nil || got != tc.format {
				t.Fatalf("the body opens as %q, %v; want %q", got, err, tc.format)
			}
		})
	}
	// A server that sends no format header is a plain one (older than
	// #2667).
	if got := backupwire.FormatOf(http.Header{}); got != backupwire.FormatPlain {
		t.Fatalf("FormatOf with no header = %q", got)
	}
}
