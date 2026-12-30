package v1

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/backupwire"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
)

// POST /v1/cluster/nodes/{id}/backup: the server {id} backs itself up
// while it runs (service.OnlineBackup) and answers with the archive, as
// `sandboxd backup` writes it. Only that server answers: another node
// answers 421 and names it, since the archive is a few GiB at most and a
// second hop would only copy it again.
//
// The archive is a secret. It holds the cell's records and, unless the
// cell uses wrapped key custody, the server key in plain text; with a
// cluster CA it holds the CA's key. So the callers are the ones that may
// make a server join token, which gets a server the same CA key and a Raft
// seat (enrollment.go): fleet.admin (op in routes.go: never a node
// certificate), and on a cell that takes links only Aerol's own
// credentials (linkCellBackupCaller). A fleet ticket may not call it: the
// route table keeps tickets off every route that moves sandbox data.
//
// Every call is logged with its caller, the node, and the archive's size
// and SHA-256 (logBackup), and on a remote cell the action log has its
// intent and outcome (routetable steps).

// Retry-After values: a backup runs for seconds to a minute; raft refuses
// a snapshot only for a moment.
const (
	backupRunningRetryAfter = "30"
	backupRetryRetryAfter   = "5"
)

func (h *handlers) clusterNodeBackup(w http.ResponseWriter, r *http.Request) {
	access, _ := controlplane.AccessFromContext(r.Context())
	id := strings.TrimSpace(r.PathValue("id"))
	answer := func(code int, outcome, msg string) {
		h.logBackup(slog.LevelWarn, access, id, outcome, "status", code, "error", msg)
		apihttp.WriteError(w, code, msg)
	}
	var c cluster.Client
	if h.deps.Service != nil {
		c = h.deps.Service.Cluster()
	}
	if _, single := c.(*cluster.Noop); c == nil || single {
		answer(http.StatusServiceUnavailable, "refused", "cluster: not enabled on this node; back a single node up with `sudo sandboxd backup` on it")
		return
	}
	switch {
	case cluster.ArrivedOverLink(r):
		answer(http.StatusForbidden, "refused", "cluster: a call that came over the link never gets a backup")
		return
	case h.servesLink() && !linkCellBackupCaller(access):
		answer(http.StatusForbidden, "refused", "cluster: this cell takes links, so a backup needs the admin token or the operator's own token")
		return
	case id != c.SelfNodeID():
		answer(http.StatusMisdirectedRequest, "refused", fmt.Sprintf("cluster: this is node %s, not %s; send the backup call to node %s's own API address", c.SelfNodeID(), id, id))
		return
	}
	b, err := h.deps.Service.OnlineBackup(r.Context())
	switch {
	case errors.Is(err, cluster.ErrBackupNotServer):
		answer(http.StatusConflict, "refused", "cluster: node "+id+" is not a server; only a server holds the cell's records to back up")
		return
	case errors.Is(err, service.ErrOnlineBackupSplit):
		answer(http.StatusConflict, "refused", err.Error())
		return
	case errors.Is(err, service.ErrOnlineBackupNoSpace):
		answer(http.StatusInsufficientStorage, "refused", err.Error())
		return
	case errors.Is(err, cluster.ErrBackupRunning):
		w.Header().Set("Retry-After", backupRunningRetryAfter)
		answer(http.StatusConflict, "busy", "cluster: a backup of node "+id+" is running; try again when it ends")
		return
	case errors.Is(err, cluster.ErrBackupRetry):
		w.Header().Set("Retry-After", backupRetryRetryAfter)
		answer(http.StatusServiceUnavailable, "busy", err.Error())
		return
	case err != nil:
		answer(http.StatusInternalServerError, "failed", err.Error())
		return
	}
	defer b.Close()
	hd := w.Header()
	hd.Set("Content-Type", backupwire.ContentType)
	if b.Format != "" {
		hd.Set(backupwire.HeaderFormat, b.Format)
	}
	if b.Format == backupwire.FormatEncrypted {
		hd.Set("Content-Type", backupwire.ContentTypeEncrypted)
		hd.Set(backupwire.HeaderRecipients, b.Recipients)
	}
	hd.Set("Content-Length", strconv.FormatInt(b.Bytes, 10))
	hd.Set("Content-Disposition", `attachment; filename="`+b.Name+`"`)
	hd.Set("Cache-Control", "no-store")
	hd.Set(backupwire.HeaderSHA256, b.SHA256)
	hd.Set(backupwire.HeaderNode, b.NodeID)
	hd.Set(backupwire.HeaderRaftIndex, strconv.FormatUint(b.Raft.Index, 10))
	hd.Set(backupwire.HeaderRaftTerm, strconv.FormatUint(b.Raft.Term, 10))
	// Logged before the first byte goes: if the server stops or the send
	// stalls part way, the log still says the keys began to leave, to whom.
	h.logBackup(slog.LevelInfo, access, id, "started", "bytes", b.Bytes,
		"sha256", b.SHA256, "format", b.Format, "recipients", b.Recipients, "raft_index", b.Raft.Index, "raft_term", b.Raft.Term, "took", b.Took)
	w.WriteHeader(http.StatusOK)
	sent, err := sendBackup(w, b)
	// Let go before the outcome is logged: a reader of the log may start
	// the next backup as soon as it sees this one end.
	_ = b.Close()
	level, outcome := slog.LevelInfo, "sent"
	if err != nil || sent != b.Bytes {
		// The status is sent already. The caller sees a short body, and
		// its SHA-256 check keeps nothing.
		level, outcome = slog.LevelWarn, "send failed"
	}
	h.logBackup(level, access, id, outcome, "status", http.StatusOK, "bytes", b.Bytes, "sent", sent,
		"sha256", b.SHA256, "raft_index", b.Raft.Index, "raft_term", b.Raft.Term, "took", b.Took, "error", errString(err))
}

// backupSendIdle is how long one part of the archive may wait for the
// caller to take it. The API server has no WriteTimeout (exec and log
// streams run long by design), so without it a caller that stops reading
// and keeps its connection open would hold the backup, and the archive
// with the server's keys, for as long as the connection lives, and every
// later backup would get 409. A test shortens it.
var backupSendIdle = 2 * time.Minute

// SetBackupSendIdleForTest shortens backupSendIdle for a test of the whole
// server (pkg/api), and returns what puts it back.
func SetBackupSendIdleForTest(d time.Duration) (restore func()) {
	old := backupSendIdle
	backupSendIdle = d
	return func() { backupSendIdle = old }
}

// backupSendChunk is one part of the archive: at the slowest a caller may
// read, 1 MiB per backupSendIdle, a few GiB still go in a day.
const backupSendChunk = 1 << 20

// sendBackup writes the archive to w one part at a time, each under a
// fresh write deadline of backupSendIdle. The wrappers between the
// server and this handler unwrap (recordingWriter in pkg/api), so the
// deadline reaches the connection; a writer that has none
// (http.ErrNotSupported, a test's recorder) is written without one.
// After the last part it flushes under the same deadline. It leaves the
// deadline set: net/http clears it once the handler returns, before the
// next request on a kept-alive connection (TestBackupRouteLetsAStalledCallerGo
// in pkg/api checks that).
func sendBackup(w http.ResponseWriter, b io.Reader) (int64, error) {
	rc := http.NewResponseController(w)
	deadline := func(t time.Time) error {
		if err := rc.SetWriteDeadline(t); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return err
		}
		return nil
	}
	buf := make([]byte, backupSendChunk)
	var sent int64
	for {
		n, rerr := io.ReadFull(b, buf)
		if n > 0 {
			if err := deadline(time.Now().Add(backupSendIdle)); err != nil {
				return sent, err
			}
			m, err := w.Write(buf[:n])
			sent += int64(m)
			if err != nil {
				return sent, err
			}
		}
		if errors.Is(rerr, io.EOF) || errors.Is(rerr, io.ErrUnexpectedEOF) {
			break
		}
		if rerr != nil {
			return sent, rerr
		}
	}
	if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return sent, err
	}
	return sent, nil
}

// logBackup is the record of one backup call, whatever its outcome: who
// asked, of which node, and what left the server.
func (h *handlers) logBackup(level slog.Level, a controlplane.Access, node, outcome string, args ...any) {
	if h.deps.Logger == nil {
		return
	}
	args = append([]any{"outcome", outcome, "node", node, "principal_kind", string(a.Principal.Kind), "principal", a.Principal.ID, "via", a.Via}, args...)
	h.deps.Logger.Log(context.Background(), level, "cluster: online backup", args...)
}

// linkCellBackupCaller is who may back a server up on a cell that takes
// links: the admin token (PAT) and the Kubernetes operator's own API
// token, both Aerol's. It is linkCellServerTokenCaller without a server's
// certificate, which op refuses anyway, and without a fleet ticket, which
// the route table refuses. Every sign-in and every other token is refused,
// as for a server join token.
func linkCellBackupCaller(a controlplane.Access) bool {
	switch a.Principal.Kind {
	case controlplane.PrincipalOperator:
		return true
	case controlplane.PrincipalToken:
		return a.Fleet && identitywire.IsOperatorTokenName(a.Principal.Name)
	}
	return false
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
