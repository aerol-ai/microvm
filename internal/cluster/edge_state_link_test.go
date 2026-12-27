package cluster

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/edgedns"
)

const edgeLinkDomain = "sandboxes.bank.example.com"

// edgeLinkAerolLB is Aerol's own load balancer in TestEdgeReportOverTheLink:
// on the cell's deny list, and under the host zone the cell takes.
const edgeLinkAerolLB = "k8s-aerol-edge-9z.elb.us-east-1.amazonaws.com"

// edgeLinkCell is a pinned cell server that leads (leading), with the
// edge rules for edgeLinkDomain and a log to read, and the certificates
// of the callers the matrix tries.
type edgeLinkCell struct {
	c       *Cluster
	leading *bool
	logs    *bytes.Buffer
	leaves  map[string]*x509.Certificate
}

func newEdgeLinkCell(t *testing.T, pinned bool) edgeLinkCell {
	t.Helper()
	w := newPinWorld(t)
	leading := true
	var logs bytes.Buffer
	c := &Cluster{nodeID: "orch-1", fsm: newPlacementFSM(), logger: slog.New(slog.NewTextHandler(&logs, nil)),
		edgeRules: edgedns.Rules{Domain: edgeLinkDomain}}
	c.leaderTermHook = func() (bool, uint64) { return leading, 1 }
	if pinned {
		c.tls = w.node(t, w.aerol, "orch-1", JoinRoleServer, w.pinsPath(t, cas(w.aerol), cas(w.data)))
	} else {
		c.tls = w.load(t, w.aerol, "orch-1", JoinRoleServer)
	}
	return edgeLinkCell{c: c, leading: &leading, logs: &logs, leaves: map[string]*x509.Certificate{
		"gw-1":  w.data.leaf(t, "gw-1", JoinRoleIngress).Leaf,
		"gw-2":  w.data.leaf(t, "gw-2", JoinRoleIngress).Leaf,
		"wkr-1": w.data.leaf(t, "wkr-1", JoinRoleWorker).Leaf,
		"s-2":   w.aerol.leaf(t, "s-2", JoinRoleServer).Leaf,
	}}
}

func edgeLinkReq(overLink bool) *http.Request {
	r := httptest.NewRequest(http.MethodPost, InternalEdgeStatePath, nil)
	if overLink {
		r = r.WithContext(ContextArrivedOverLink(r.Context()))
	}
	return r
}

// The leader takes a report only from a gateway of its data plane, as
// itself over the link, under role pins, for its recorded domain. Every
// other caller gets the refusal's status and code, and nothing is kept.
func TestTakeEdgeReport(t *testing.T) {
	good := edgeReport("34.120.7.10")
	good.Domain = edgeLinkDomain
	for _, tc := range []struct {
		name     string
		peer     string
		overLink bool
		unpinned bool
		follower bool
		noDomain bool
		rep      func(edgedns.Report) edgedns.Report
		status   int
		code     string
		// warned: the refusal is logged at Warn (a follower's is not).
		warned bool
	}{
		{name: "a gateway over the link", peer: "gw-1", overLink: true},
		{name: "a gateway not over the link", peer: "gw-1", status: http.StatusForbidden, code: edgedns.ErrCodeNotGateway, warned: true},
		// A worker behind the gateway also reaches the cell over the
		// link, with its own certificate.
		{name: "a worker over the link", peer: "wkr-1", overLink: true, status: http.StatusForbidden, code: edgedns.ErrCodeNotGateway, warned: true},
		{name: "a server's certificate over the link", peer: "s-2", overLink: true, status: http.StatusForbidden, code: edgedns.ErrCodeNotGateway, warned: true},
		{name: "no role pins", peer: "gw-1", overLink: true, unpinned: true, status: http.StatusForbidden, code: edgedns.ErrCodeNoRolePins, warned: true},
		{name: "no recorded domain", peer: "gw-1", overLink: true, noDomain: true, status: http.StatusConflict, code: edgedns.ErrCodeNoRecordedDomain, warned: true},
		{name: "a follower", peer: "gw-1", overLink: true, follower: true, status: http.StatusServiceUnavailable, code: edgedns.ErrCodeNotLeader},
		// Only the leader judges a report. In a settings roll the servers'
		// rules differ for a while, and a follower's 400 would show on the
		// gateway's /health, and as an EdgeStateRefused event, for a report
		// the leader may take.
		{name: "a follower, with a report the leader would refuse", peer: "gw-1", overLink: true, follower: true, status: http.StatusServiceUnavailable, code: edgedns.ErrCodeNotLeader,
			rep: func(r edgedns.Report) edgedns.Report { r.Addresses = []string{"10.0.0.5"}; return r }},
		{name: "another domain", peer: "gw-1", overLink: true, status: http.StatusBadRequest, code: edgedns.ErrCodeInvalidReport, warned: true,
			rep: func(r edgedns.Report) edgedns.Report { r.Domain = "other.example.com"; return r }},
		{name: "a private address", peer: "gw-1", overLink: true, status: http.StatusBadRequest, code: edgedns.ErrCodeInvalidReport, warned: true,
			rep: func(r edgedns.Report) edgedns.Report { r.Addresses = []string{"10.0.0.5"}; return r }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cell := newEdgeLinkCell(t, !tc.unpinned)
			*cell.leading = !tc.follower
			if tc.noDomain {
				cell.c.edgeRules.Domain = ""
			}
			rep := good
			if tc.rep != nil {
				rep = tc.rep(rep)
			}
			leaf := cell.leaves[tc.peer]
			if leaf == nil {
				leaf = cell.leaves["gw-2"]
			}
			refused := edgeReportRefused.Value()
			st, err := cell.c.takeEdgeReport(edgeLinkReq(tc.overLink), tc.peer, leaf, rep)
			if tc.status == 0 {
				if err != nil || st.Report == nil || !slices.Equal(st.Report.Addresses, []string{"34.120.7.10"}) || st.ReceivedAt == nil {
					t.Fatalf("= %+v, %v; want the report taken", st, err)
				}
				if !strings.Contains(cell.logs.String(), "a gateway reported the edge state") || !strings.Contains(cell.logs.String(), "node_id=gw-1") {
					t.Fatalf("a change is logged with the gateway: %s", cell.logs.String())
				}
				return
			}
			var re *edgeReportError
			if !errors.As(err, &re) || re.status != tc.status || re.code != tc.code {
				t.Fatalf("err = %v, want %d %s", err, tc.status, tc.code)
			}
			if !edgeCellCodes[re.code] {
				t.Fatalf("code %q is not in edgeCellCodes: a gateway would not show it", re.code)
			}
			if edgeReportRefused.Value() != refused+1 {
				t.Fatal("the refusal was not counted")
			}
			*cell.leading = true
			if kept, _ := cell.c.EdgeState(); kept.Report != nil {
				t.Fatalf("a refused report was kept: %+v", kept.Report)
			}
			if got := strings.Contains(cell.logs.String(), "refused a gateway's edge state report"); got != tc.warned {
				t.Fatalf("warned = %v, want %v: %s", got, tc.warned, cell.logs.String())
			}
		})
	}
}

// A gateway whose file is behind the operator's last change: the leader
// answers 409 stale_report, keeps the newer report, counts a refusal and
// logs nothing at Warn, for a ConfigMap swap is the normal path (#2311).
func TestTakeEdgeReportStale(t *testing.T) {
	cell := newEdgeLinkCell(t, true)
	newer := edgeReport("34.120.7.11")
	newer.Domain, newer.Generation = edgeLinkDomain, 6
	if _, err := cell.c.takeEdgeReport(edgeLinkReq(true), "gw-1", cell.leaves["gw-1"], newer); err != nil {
		t.Fatal(err)
	}
	older := edgeReport("34.120.7.10")
	older.Domain, older.Generation = edgeLinkDomain, 5
	refused := edgeReportRefused.Value()
	_, err := cell.c.takeEdgeReport(edgeLinkReq(true), "gw-2", cell.leaves["gw-2"], older)
	var re *edgeReportError
	if !errors.As(err, &re) || re.status != http.StatusConflict || re.code != edgedns.ErrCodeStaleReport || !edgeCellCodes[re.code] {
		t.Fatalf("err = %v, want 409 %s", err, edgedns.ErrCodeStaleReport)
	}
	if edgeReportRefused.Value() != refused+1 {
		t.Fatal("the stale report was not counted")
	}
	if kept, _ := cell.c.EdgeState(); kept.Report == nil || !slices.Equal(kept.Report.Addresses, []string{"34.120.7.11"}) || kept.Report.Generation != 6 {
		t.Fatalf("the leader holds %+v, want the newer report", kept.Report)
	}
	if strings.Contains(cell.logs.String(), "refused a gateway's edge state report") {
		t.Fatalf("a stale report was logged at Warn: %s", cell.logs.String())
	}
}

// Many gateways send the same report: a repeat spends none of the limit,
// so more gateways than the burst are all taken. Distinct reports past the
// burst are 429. A report that goes back to the one before the last is a
// flip: counted, and logged at Warn.
func TestTakeEdgeReportManyGatewaysAndFlips(t *testing.T) {
	cell := newEdgeLinkCell(t, true)
	rep := func(addr string) edgedns.Report {
		r := edgeReport(addr)
		r.Domain = edgeLinkDomain
		return r
	}
	changes := edgeReportChanges.Value()
	for i := range 20 {
		if _, err := cell.c.takeEdgeReport(edgeLinkReq(true), "gw-1", cell.leaves["gw-1"], rep("34.120.7.10")); err != nil {
			t.Fatalf("gateway %d's copy of the report: %v", i+1, err)
		}
	}
	if got := edgeReportChanges.Value() - changes; got != 1 {
		t.Fatalf("20 copies of one report made %d changes, want 1", got)
	}
	if strings.Count(cell.logs.String(), "a gateway reported the edge state") != 1 {
		t.Fatalf("a repeat was logged as a change: %s", cell.logs.String())
	}

	flips := edgeReportFlips.Value()
	// 10 → 11 → 10: a flip. Then 12 and 13: new reports, not flips.
	for i, tc := range []struct {
		addr string
		flip bool
	}{{"34.120.7.11", false}, {"34.120.7.10", true}, {"34.120.7.12", false}, {"34.120.7.13", false}} {
		before := edgeReportFlips.Value()
		if _, err := cell.c.takeEdgeReport(edgeLinkReq(true), "gw-2", cell.leaves["gw-2"], rep(tc.addr)); err != nil {
			t.Fatalf("change %d: %v", i+1, err)
		}
		if got := edgeReportFlips.Value() - before; got != map[bool]int64{true: 1}[tc.flip] {
			t.Fatalf("change %d to %s: flips moved by %d, want flip %v", i+1, tc.addr, got, tc.flip)
		}
	}
	if edgeReportFlips.Value()-flips != 1 || !strings.Contains(cell.logs.String(), "went back to the one before the last") {
		t.Fatalf("the flip was not logged: %s", cell.logs.String())
	}

	// The burst is 6 changes and 5 are spent; the next distinct ones are
	// refused 429, and the report taken last is still kept.
	var limited *edgeReportError
	for i := range 3 {
		_, err := cell.c.takeEdgeReport(edgeLinkReq(true), "gw-1", cell.leaves["gw-1"], rep(fmt.Sprintf("34.120.8.%d", i+1)))
		if errors.As(err, &limited) {
			break
		}
	}
	if limited == nil || limited.status != http.StatusTooManyRequests || limited.code != edgedns.ErrCodeRateLimited {
		t.Fatalf("distinct reports past the burst: %v, want 429 %s", limited, edgedns.ErrCodeRateLimited)
	}
	// A repeat of what is kept is still taken under the limit.
	kept, _ := cell.c.EdgeState()
	if _, err := cell.c.takeEdgeReport(edgeLinkReq(true), "gw-1", cell.leaves["gw-1"], *kept.Report); err != nil {
		t.Fatalf("a repeat while limited: %v", err)
	}
}

// The internal server's route: no hook is 404; a body that is not one
// report is 400 before the hook runs; the hook's refusals answer JSON
// with their status, code and Retry-After; a taken report answers the
// state; a body over the cap is 400.
func TestInternalServerEdgeReport(t *testing.T) {
	cts := linkTestTLS(t, map[string]string{"orch-1": JoinRoleServer, "gw-1": JoinRoleIngress})
	srv, err := startInternalServer("127.0.0.1:0", cts["orch-1"], func(context.Context, []byte) error { return nil }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	srv.SetPeerAuthorizer(func(string) bool { return true })
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cts["gw-1"].clientConfig()}}
	post := func(body string) (*http.Response, edgedns.ErrorBody, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, "https://"+srv.Addr()+InternalEdgeStatePath, strings.NewReader(body))
		SetPeerNodeIDHeader(req, "gw-1")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		var eb edgedns.ErrorBody
		_ = json.Unmarshal(raw, &eb)
		return resp, eb, string(raw)
	}
	good := `{"domain":"` + edgeLinkDomain + `","addresses":["34.120.7.10"],"dns":{"status":"True"}}`
	if resp, _, _ := post(good); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("no hook: %d", resp.StatusCode)
	}

	var calls int
	var answer error
	var got struct {
		peer string
		rep  edgedns.Report
		link bool
	}
	srv.SetEdgeReportHandler(func(r *http.Request, peerID string, leaf *x509.Certificate, rep edgedns.Report) (edgedns.ReportState, error) {
		calls++
		got.peer, got.rep, got.link = peerID, rep, ArrivedOverLink(r)
		if answer != nil {
			return edgedns.ReportState{}, answer
		}
		at := time.Unix(1_800_000_000, 0).UTC()
		return edgedns.ReportState{Report: &rep, ReceivedAt: &at}, nil
	})
	for _, tc := range []struct {
		name, body string
	}{
		{"not JSON", "{"},
		{"no domain", `{"addresses":["34.120.7.10"]}`},
		{"two values", good + good},
		{"over the cap", `{"domain":"` + strings.Repeat("a", edgedns.MaxReportFileBytes) + `"}`},
	} {
		if resp, eb, raw := post(tc.body); resp.StatusCode != http.StatusBadRequest || eb.Error != edgedns.ErrCodeInvalidReport || !edgeCellCodes[eb.Error] {
			t.Fatalf("%s: %d %s", tc.name, resp.StatusCode, raw)
		}
	}
	if calls != 0 {
		t.Fatalf("the hook ran %d times for bodies that are not a report", calls)
	}

	resp, _, raw := post(good)
	var st edgedns.ReportState
	if resp.StatusCode != http.StatusOK || json.Unmarshal([]byte(raw), &st) != nil || st.Report == nil || st.Report.Domain != edgeLinkDomain {
		t.Fatalf("taken: %d %s", resp.StatusCode, raw)
	}
	// Not over the link here: the hook reads the call's context.
	if got.peer != "gw-1" || got.link || !slices.Equal(got.rep.Addresses, []string{"34.120.7.10"}) {
		t.Fatalf("the hook saw %+v", got)
	}
	for _, tc := range []struct {
		name       string
		err        error
		status     int
		code       string
		retryAfter string
	}{
		{"not a gateway", &edgeReportError{http.StatusForbidden, edgedns.ErrCodeNotGateway, "x"}, http.StatusForbidden, edgedns.ErrCodeNotGateway, ""},
		{"rate limited", &edgeReportError{http.StatusTooManyRequests, edgedns.ErrCodeRateLimited, "x"}, http.StatusTooManyRequests, edgedns.ErrCodeRateLimited, "10"},
		{"a follower", edgeNotLeader(), http.StatusServiceUnavailable, edgedns.ErrCodeNotLeader, "1"},
		{"lost the lead after the put", ErrNotLeader, http.StatusServiceUnavailable, edgedns.ErrCodeNotLeader, "1"},
		{"stale", &edgeReportError{http.StatusConflict, edgedns.ErrCodeStaleReport, "x"}, http.StatusConflict, edgedns.ErrCodeStaleReport, ""},
		{"anything else", errors.New("disk on fire"), http.StatusInternalServerError, edgeCodeInternal, ""},
	} {
		answer = tc.err
		resp, eb, raw := post(good)
		if resp.StatusCode != tc.status || eb.Error != tc.code || !edgeCellCodes[eb.Error] || resp.Header.Get("Retry-After") != tc.retryAfter {
			t.Fatalf("%s: %d %s Retry-After %q", tc.name, resp.StatusCode, raw, resp.Header.Get("Retry-After"))
		}
		// Every refusal carries the route's mark (#2321).
		var mark edgeRefusal
		if json.Unmarshal([]byte(raw), &mark) != nil || mark.Route != InternalEdgeStatePath {
			t.Fatalf("%s: no route mark: %s", tc.name, raw)
		}
	}
	srv.SetEdgeReportHandler(nil)
	if resp, _, _ := post(good); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("hook removed: %d", resp.StatusCode)
	}
	var nilSrv *internalServer
	nilSrv.SetEdgeReportHandler(nil)
}

// A follower's answer reads as ErrNotLeader through the peer client, so
// a gateway tells "send to the new leader" from a refusal.
func TestEdgeNotLeaderReadsAsErrNotLeader(t *testing.T) {
	rr := httptest.NewRecorder()
	writeEdgeReportError(rr, edgeNotLeader())
	a := &Agent{nodeID: "gw-1"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(rr.Code)
		_, _ = w.Write(rr.Body.Bytes())
	}))
	defer srv.Close()
	err := a.doHTTPRequest(context.Background(), srv.Client(), srv.URL, http.MethodPost, []byte("{}"), nil)
	if !errors.Is(err, ErrNotLeader) {
		t.Fatalf("err = %v, want ErrNotLeader", err)
	}
}

// A code added after a gateway was built (#2321): the route's answer, read
// through the gateway's peer client, shows that code on /health, and its
// status says how soon the same report goes again. The same body from
// anything but the route, with no mark, shows only the status.
func TestEdgeReportNewerCellCodeReachesHealth(t *testing.T) {
	for _, tc := range []struct {
		name  string
		e     *edgeReportError
		state string
		wait  time.Duration
	}{
		{"a refusal", &edgeReportError{http.StatusConflict, "a_newer_refusal", "x"}, edgedns.GatewayReportRefused, edgeReportEvery},
		{"not now", &edgeReportError{http.StatusServiceUnavailable, "draining", "x"}, edgedns.GatewayReportFailed, edgeReportRetry},
	} {
		rr := httptest.NewRecorder()
		writeEdgeReportError(rr, tc.e)
		var unmarked edgedns.ErrorBody
		if err := json.Unmarshal(rr.Body.Bytes(), &unmarked); err != nil {
			t.Fatal(err)
		}
		hop, _ := json.Marshal(unmarked)
		for _, ans := range []struct {
			body        []byte
			state, code string
			wait        time.Duration
		}{
			{rr.Body.Bytes(), tc.state, tc.e.code, tc.wait},
			{hop, edgedns.GatewayReportFailed, fmt.Sprintf("http_%d", tc.e.status), edgeReportRetry},
		} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(rr.Code)
				_, _ = w.Write(ans.body)
			}))
			a := &Agent{nodeID: "gw-1"}
			err := a.doHTTPRequest(context.Background(), srv.Client(), srv.URL, http.MethodPost, []byte("{}"), nil)
			srv.Close()
			if state, code, wait := edgeReportOutcome(err); state != ans.state || code != ans.code || wait != ans.wait {
				t.Fatalf("%s, %s: %s %s %v, want %s %s %v", tc.name, ans.body, state, code, wait, ans.state, ans.code, ans.wait)
			}
		}
	}
}

// The refusal's wire form, written out (#2337). Gateways and cells of
// different builds talk through these bytes, so a renamed JSON field must
// fail here even when both sides of one build agree on the new name.
// The cell writes exactly this body, and a gateway reads a refusal in
// this form, from a cell of any later build, as the route's own.
func TestEdgeRefusalWireForm(t *testing.T) {
	const wire = `{"error":"a_newer_refusal","reason":"why","route":"/internal/edge-state"}`
	t.Run("the cell writes", func(t *testing.T) {
		rr := httptest.NewRecorder()
		writeEdgeReportError(rr, &edgeReportError{http.StatusConflict, "a_newer_refusal", "why"})
		// The whole body, so "error" and "reason", which gateways from
		// before the mark read, are pinned with "route".
		if got := rr.Body.String(); got != wire+"\n" {
			t.Fatalf("the route wrote %q, want %q", got, wire+"\n")
		}
	})
	t.Run("the gateway reads", func(t *testing.T) {
		state, code, wait := edgeReportOutcome(statusError{status: http.StatusConflict, message: wire})
		if state != edgedns.GatewayReportRefused || code != "a_newer_refusal" || wait != edgeReportEvery {
			t.Fatalf("the gateway read %s as %s %s %v", wire, state, code, wait)
		}
	})
}

// End to end, under role pins: a real cell server with the link, and a
// real gateway whose certificate the data plane's CA signed. The gateway
// reads the report file and sends it over its link session; the leader
// checks and keeps it; the gateway's /health status follows the cell's
// answers, and a new file goes at its next read. The cell's deny list and
// host zones come from its config through New, so a report naming Aerol's
// own range or load balancer is refused, and a load balancer's name under
// a host zone is taken, on the path a real cell runs.
func TestEdgeReportOverTheLink(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a Raft node and an agent")
	}
	w := newPinWorld(t)
	pins := w.pinsPath(t, cas(w.aerol), cas(w.data))
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	// Restored in a cleanup registered before the agent's, so after it
	// closes: its loop reads them.
	poll, retry := edgeReportPoll, edgeReportRetry
	t.Cleanup(func() { edgeReportPoll, edgeReportRetry = poll, retry })
	edgeReportPoll = 20 * time.Millisecond
	// The gateway's first call to the cell carries no cell generation id
	// yet: the cell answers 503 with its id (a mismatch, which reads as
	// ErrNotLeader), the gateway learns the id, and the report goes again
	// after edgeReportRetry. At 30 s that is the whole of linkWaitLong.
	edgeReportRetry = 100 * time.Millisecond

	ocfg := testClusterConfig(t, "orch-1", true, nil, fmt.Sprintf("http://127.0.0.1:%d", pickFreeTCPPort(t)), t.TempDir())
	ocfg.NodeRole = config.NodeRoleServer
	ocfg.ClusterTLSDir = w.tlsDir(t, w.aerol.leaf(t, "orch-1", JoinRoleServer))
	ocfg.ClusterCAPinsFile = pins
	ocfg.ClusterLinkListenAddr = "127.0.0.1:0"
	ocfg.ClusterEdgeDomain = edgeLinkDomain
	// Aerol's own range and load balancer, the last under the one zone the
	// cell takes host names under: only the deny list refuses it.
	denied, err := edgedns.ParseDenied("SB_CLUSTER_EDGE_DENY", "44.200.0.0/16, "+edgeLinkAerolLB)
	if err != nil {
		t.Fatal(err)
	}
	zones, err := edgedns.ParseHostZones("SB_CLUSTER_EDGE_HOST_ZONES", "elb.us-east-1.amazonaws.com")
	if err != nil {
		t.Fatal(err)
	}
	ocfg.ClusterEdgeDenied, ocfg.ClusterEdgeHostZones = denied, zones
	orch, closeOrch := newTestClusterFromConfig(t, ocfg)
	defer closeOrch()
	linkWaitLong(t, "orchestrator leader", func() bool { return orch.Leader() == "orch-1" })

	dir := t.TempDir()
	orchFile := filepath.Join(dir, "orchestrator.json")
	reportFile := filepath.Join(dir, "report", "report.json")
	if err := os.WriteFile(orchFile, []byte(`{"endpoints":["`+orch.link.addr.String()+`"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(reportFile), 0o700); err != nil {
		t.Fatal(err)
	}
	gcfg := config.Config{
		EnableCluster:              true,
		NodeID:                     "gw-1",
		NodeRole:                   config.NodeRoleIngress,
		GossipBindAddr:             "127.0.0.1:0",
		GossipAdvertiseAddr:        "127.0.0.1:0",
		SelfAPIAdvertiseURL:        fmt.Sprintf("http://127.0.0.1:%d", pickFreeTCPPort(t)),
		ClusterRaftCommitTimeout:   2 * time.Second,
		ClusterTLSDir:              w.tlsDir(t, w.data.leaf(t, "gw-1", JoinRoleIngress)),
		ClusterCAPinsFile:          pins,
		ClusterInternalListenAddr:  net.JoinHostPort("127.0.0.1", fmt.Sprint(pickFreeTCPPort(t))),
		ClusterOrchestratorRemote:  true,
		ClusterOrchestratorFile:    orchFile,
		ClusterLinkEntryListenAddr: net.JoinHostPort("127.0.0.1", fmt.Sprint(pickFreeTCPPort(t))),
		ClusterEdgeReportFile:      reportFile,
	}
	testClusterMu.Lock()
	gw, err := NewAgent(gcfg, logger, nil)
	testClusterMu.Unlock()
	if err != nil {
		t.Fatalf("NewAgent: %v", err)
	}
	guardClusterConfig(t, &gw.cfg)
	t.Cleanup(sync.OnceFunc(func() { _ = gw.Close() }))

	status := func() string {
		st, ok := gw.EdgeReport()
		if !ok {
			return "none"
		}
		return st.State + "/" + st.Code + "/" + st.Report
	}
	linkWaitLong(t, "no report yet", func() bool { return status() == edgedns.GatewayReportWaiting+"//" })

	write := func(body string) string {
		t.Helper()
		if err := os.WriteFile(reportFile, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return edgedns.ReportDigest([]byte(body))
	}
	d := write(`{"domain":"` + edgeLinkDomain + `","addresses":["34.120.7.10"],"dns":{"status":"True","reason":"Pointed"}}`)
	linkWaitLong(t, "the report taken", func() bool { return status() == edgedns.GatewayReportTaken+"//"+d })
	kept, err := orch.EdgeState()
	if err != nil || kept.Report == nil || !slices.Equal(kept.Report.Addresses, []string{"34.120.7.10"}) {
		t.Fatalf("the leader holds %+v, %v", kept, err)
	}

	// A load balancer's name under the cell's host zone: taken. With no
	// host zones the cell takes IP addresses only.
	lb := "k8s-aerolvm-edge-1a2b.elb.us-east-1.amazonaws.com"
	d = write(`{"domain":"` + edgeLinkDomain + `","addresses":["34.120.7.10","` + lb + `"],"dns":{"status":"True","reason":"Pointed"}}`)
	linkWaitLong(t, "the host name taken", func() bool { return status() == edgedns.GatewayReportTaken+"//"+d })
	want := []string{"34.120.7.10", lb}
	if kept, err := orch.EdgeState(); err != nil || kept.Report == nil || !slices.Equal(kept.Report.Addresses, want) {
		t.Fatalf("the leader holds %+v, %v; want addresses %q", kept, err, want)
	}

	// An address in Aerol's range, Aerol's own load balancer, and a private
	// address: each refused, and the kept report stays.
	for _, addr := range []string{"44.200.1.1", edgeLinkAerolLB, "10.0.0.5"} {
		d = write(`{"domain":"` + edgeLinkDomain + `","addresses":["` + addr + `"],"dns":{"status":"True"}}`)
		linkWaitLong(t, "the report naming "+addr+" refused", func() bool {
			return status() == edgedns.GatewayReportRefused+"/"+edgedns.ErrCodeInvalidReport+"/"+d
		})
		if kept, _ := orch.EdgeState(); !slices.Equal(kept.Report.Addresses, want) {
			t.Fatalf("a refused report naming %s replaced the kept one: %+v", addr, kept.Report)
		}
	}

	// The gateway's view carries the leader's term, which a new term of
	// the same leader changes (#2311).
	if _, term := orch.leaderTerm(); term == 0 || gw.link.view().LeaderTerm != term {
		t.Fatalf("the gateway's view has term %d, the leader is in %d", gw.link.view().LeaderTerm, term)
	}

	// The operator's numbered reports: a newer one is taken; an older one,
	// a gateway the kubelet has not swapped yet, is stale and changes
	// nothing (#2311).
	d = write(`{"domain":"` + edgeLinkDomain + `","addresses":["34.120.7.11"],"dns":{"status":"True"},"generation":6}`)
	linkWaitLong(t, "generation 6 taken", func() bool { return status() == edgedns.GatewayReportTaken+"//"+d })
	d = write(`{"domain":"` + edgeLinkDomain + `","addresses":["34.120.7.10"],"dns":{"status":"True"},"generation":5}`)
	linkWaitLong(t, "generation 5 stale", func() bool {
		return status() == edgedns.GatewayReportFailed+"/"+edgedns.ErrCodeStaleReport+"/"+d
	})
	if kept, _ := orch.EdgeState(); kept.Report == nil || !slices.Equal(kept.Report.Addresses, []string{"34.120.7.11"}) || kept.Report.Generation != 6 {
		t.Fatalf("a stale report replaced the kept one: %+v", kept.Report)
	}

	d = write(`not json`)
	linkWaitLong(t, "a bad file", func() bool {
		return status() == edgedns.GatewayReportBadFile+"/"+edgedns.GatewayCodeNotAReport+"/"+d
	})
}
