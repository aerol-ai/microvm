package clustercreate

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A reserve that failed with an error neither WritePeerCallFailure nor the
// API table knows answers fixed words, with the same 503 and no Retry-After
// as before. Tenants never see node names, and such an error can carry one
// (a new cluster error, a leader's own text): it goes to the node log with
// the sandbox id, one line per gap, however fast the creates come.
func TestPrepareReserveFallbackNamesNoNode(t *testing.T) {
	reserveFailedLog.Reset()
	t.Cleanup(reserveFailedLog.Reset)
	unknown := fmt.Errorf("cluster: reserve refused by worker-7f3 (https://10.0.3.17:7443): %w", errors.New("quarantined"))
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	reserve := func(id string) (int, string, http.Header) {
		t.Helper()
		stub := &clusterStub{
			Noop:         cluster.NewNoop("node-a", "http://node-a", ""),
			selectTarget: cluster.PlacementTarget{NodeID: "node-a", APIURL: "http://node-a", IsSelf: true},
			reserveErr:   unknown,
		}
		w := httptest.NewRecorder()
		var status int
		var message string
		_, ok := Prepare(w, httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil), testServiceWithCluster(stub), models.CreateSandboxRequest{Image: "alpine:3.20"},
			func(_ http.ResponseWriter, code int, _, msg string) { status, message = code, msg },
			PrepareOptions{PreferredSandboxID: id, Logger: logger})
		if ok {
			t.Fatal("Prepare = ok after a failed reserve")
		}
		return status, message, w.Header()
	}

	status, message, header := reserve("sb-first")
	if status != http.StatusServiceUnavailable || header.Get("Retry-After") != "" {
		t.Fatalf("answer = %d (Retry-After %q), want 503 with none, as before", status, header.Get("Retry-After"))
	}
	if message != reserveFailedMessage {
		t.Fatalf("answer = %q, want %q", message, reserveFailedMessage)
	}
	for _, word := range []string{"worker-7f3", "10.0.3.17", "quarantined"} {
		if strings.Contains(message, word) {
			t.Fatalf("answer %q carries %q", message, word)
		}
	}
	for _, want := range []string{"sandbox_id=sb-first", "worker-7f3", "10.0.3.17", "quarantined"} {
		if !strings.Contains(logs.String(), want) {
			t.Fatalf("log %q lacks %q", logs.String(), want)
		}
	}

	// A burst of the same failure leaves no more lines in the gap; the
	// line after it names the creates it held back.
	for _, id := range []string{"sb-2", "sb-3", "sb-4"} {
		reserve(id)
	}
	if n := strings.Count(logs.String(), "reserve placement failed"); n != 1 {
		t.Fatalf("log lines in the gap = %d, want 1: %q", n, logs.String())
	}
	reserveFailedLog.Reset()
	logs.Reset()
	reserve("sb-5")
	if !strings.Contains(logs.String(), "suppressed=3") || !strings.Contains(logs.String(), "held_back=sb-2,sb-3,sb-4") {
		t.Fatalf("line after the gap = %q, want suppressed=3 held_back=sb-2,sb-3,sb-4", logs.String())
	}
}
