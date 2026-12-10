package clusterroute

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
)

// resetRefusalLogs lets each refusal kind's next line through, so one
// test's line does not hold back the next test's.
func resetRefusalLogs(t *testing.T) {
	t.Helper()
	ResetLogLimits()
	t.Cleanup(ResetLogLimits)
}

// The owner-routing refusals answer tenants through the real wrapper, so
// they name no node and no address: a lookup error from a worker or a
// gateway node quotes a server's internal URL, and the owner with no
// address yet is a node id. The status stays a 503 with no Retry-After,
// as before. The node log gets the error or the node, by id or by name.
func TestWrapRefusalsNameNoNode(t *testing.T) {
	addrErr := errors.New(`cluster: owner lookup: Post "https://10.0.3.17:7443/internal/owner": read tcp 10.0.3.9:51234->10.0.3.17:7443: connection reset by peer`)
	for _, tc := range []struct {
		name       string
		stub       *stubCluster
		resolve    bool
		want       string
		hide, logs []string
	}{
		{"owner lookup error", &stubCluster{Noop: cluster.NewNoop("self", "", ""), ownerErr: addrErr}, false,
			"cluster: owner lookup failed; retry shortly", []string{"10.0.3.17", "7443", "reset"}, []string{"10.0.3.17", "sb-1"}},
		{"name lookup error", &stubCluster{Noop: cluster.NewNoop("self", "", ""), ownerErr: cluster.ErrUnknownSandbox, nameErr: addrErr}, true,
			"cluster: owner lookup failed; retry shortly", []string{"10.0.3.17", "7443"}, []string{"10.0.3.17"}},
		{"owner has no address", &stubCluster{Noop: cluster.NewNoop("self", "", ""), owner: cluster.OwnerInfo{NodeID: "worker-7f3"}}, false,
			OwnerAddressUnknownMessage, []string{"worker-7f3"}, []string{"worker-7f3", "sb-1"}},
		{"owner of a name has no address", &stubCluster{Noop: cluster.NewNoop("self", "", ""), ownerErr: cluster.ErrUnknownSandbox, nameOwner: cluster.OwnerInfo{NodeID: "worker-7f3"}}, true,
			OwnerAddressUnknownMessage, []string{"worker-7f3"}, []string{"worker-7f3"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetRefusalLogs(t)
			var logs bytes.Buffer
			h, ran := local()
			rr := httptest.NewRecorder()
			Wrap(svcWith(t, tc.stub), Options{ResolveName: tc.resolve, WriteError: writeErr, Logger: slog.New(slog.NewTextHandler(&logs, nil))}, h).
				ServeHTTP(rr, req("sb-1"))
			if *ran || rr.Code != http.StatusServiceUnavailable || rr.Header().Get("Retry-After") != "" {
				t.Fatalf("answer = %d (Retry-After %q, local ran %v), want a 503 with no Retry-After", rr.Code, rr.Header().Get("Retry-After"), *ran)
			}
			if got := strings.TrimSpace(rr.Body.String()); got != tc.want {
				t.Fatalf("answer = %q, want %q", got, tc.want)
			}
			for _, word := range tc.hide {
				if strings.Contains(rr.Body.String(), word) {
					t.Fatalf("answer %q carries %q", rr.Body.String(), word)
				}
			}
			for _, word := range tc.logs {
				if !strings.Contains(logs.String(), word) {
					t.Fatalf("log %q lacks %q", logs.String(), word)
				}
			}
		})
	}
}

// A caller that repeats a refused call leaves one log line per gap, not one
// per call; the answers stay the same, and a nil logger logs nothing.
func TestRefusalLogsAreSpacedOut(t *testing.T) {
	resetRefusalLogs(t)
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	for range 5 {
		rr := httptest.NewRecorder()
		WriteLookupFailed(rr, writeErr, logger, SnapshotHomeLookup, "snap-a", errors.New("dial tcp 10.0.3.17:7443: connection refused"))
		if rr.Code != http.StatusServiceUnavailable || strings.TrimSpace(rr.Body.String()) != "cluster: snapshot home lookup failed; retry shortly" {
			t.Fatalf("answer = %d %q", rr.Code, rr.Body.String())
		}
		rr = httptest.NewRecorder()
		WriteOwnerAddressUnknown(rr, writeErr, logger, "sb-1", "worker-7f3")
		if rr.Code != http.StatusServiceUnavailable || strings.TrimSpace(rr.Body.String()) != OwnerAddressUnknownMessage {
			t.Fatalf("answer = %d %q", rr.Code, rr.Body.String())
		}
	}
	if n := strings.Count(logs.String(), "a lookup for an API call failed"); n != 1 {
		t.Fatalf("lookup lines = %d, want 1: %q", n, logs.String())
	}
	if n := strings.Count(logs.String(), "has no address yet"); n != 1 {
		t.Fatalf("owner-address lines = %d, want 1: %q", n, logs.String())
	}
	if !strings.Contains(logs.String(), "lookup=\"snapshot home lookup\"") || !strings.Contains(logs.String(), "key=snap-a") {
		t.Fatalf("lookup line lacks its lookup and key: %q", logs.String())
	}
	resetRefusalLogs(t)
	rr := httptest.NewRecorder()
	WriteOwnerAddressUnknown(rr, writeErr, nil, "sb-1", "worker-7f3")
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("answer with no logger = %d", rr.Code)
	}
}

// Each kind of line has its own limiter: a burst of failed owner lookups
// does not hide a snapshot-home lookup that failed for another reason, a
// burst of "unavailable" snapshot lines does not hide a "left" one, and a
// burst about one owner node does not hide another: the line after the gap
// names it.
func TestRefusalLogKindsDoNotHideEachOther(t *testing.T) {
	resetRefusalLogs(t)
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	for range 20 {
		WriteLookupFailed(httptest.NewRecorder(), writeErr, logger, OwnerLookup, "sb-1", errors.New("owner lookup: leader gone"))
		WriteLookupFailed(httptest.NewRecorder(), writeErr, logger, SandboxNameLookup, "my-box", errors.New("name lookup: leader gone"))
	}
	WriteLookupFailed(httptest.NewRecorder(), writeErr, logger, SnapshotHomeLookup, "snap-a", errors.New("snapshot index: disk full"))
	for _, want := range []string{`lookup="owner lookup"`, `lookup="sandbox name lookup"`, `lookup="snapshot home lookup"`, "snapshot index: disk full"} {
		if !strings.Contains(logs.String(), want) {
			t.Fatalf("log %q lacks %q", logs.String(), want)
		}
	}

	// Snapshot lines, through the real wrap: a node that is down, then one
	// that left. Both lines name the snapshot.
	logs.Reset()
	down := &snapStub{Noop: cluster.NewNoop("self", "", ""), home: "node-b", found: true, members: []cluster.Member{{NodeID: "node-b", Alive: false}}}
	left := &snapStub{Noop: cluster.NewNoop("self", "", ""), home: "node-gone", found: true}
	name := func(r *http.Request) string { return r.PathValue("id") }
	for _, c := range []*snapStub{down, down, down, left} {
		h, _ := local()
		WrapSnapshot(svcWith(t, c), name, writeErr, h, logger).ServeHTTP(httptest.NewRecorder(), snapReq(false))
	}
	if strings.Count(logs.String(), "is unavailable") != 1 || !strings.Contains(logs.String(), "left the cluster") ||
		strings.Count(logs.String(), "snapshot=snap-a") != 2 {
		t.Fatalf("snapshot lines = %q, want one 'unavailable', one 'left', both naming snap-a", logs.String())
	}

	// One kind, many nodes: 50 calls for worker-a hold back worker-b; the
	// line after the gap names both.
	logs.Reset()
	for range 50 {
		WriteOwnerAddressUnknown(httptest.NewRecorder(), writeErr, logger, "sb-a", "worker-a")
	}
	WriteOwnerAddressUnknown(httptest.NewRecorder(), writeErr, logger, "sb-b", "worker-b")
	ResetLogLimits() // the gap has passed
	WriteOwnerAddressUnknown(httptest.NewRecorder(), writeErr, logger, "sb-c", "worker-c")
	if !strings.Contains(logs.String(), "node=worker-c suppressed=50 held_back=worker-a,worker-b") {
		t.Fatalf("log %q, want the line after the gap to name worker-a and worker-b", logs.String())
	}
}
