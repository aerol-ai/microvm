package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/agenttools"
	"github.com/aerol-ai/microvm/internal/agenttools/agenttoolstest"
	"github.com/aerol-ai/microvm/pkg/models"
)

// fakeCluster plays the /v1/cluster routes the node verbs call.
type fakeCluster struct {
	t   *testing.T
	srv *httptest.Server

	mu       sync.Mutex
	members  []map[string]any
	leader   string
	owned    map[string][]string // node -> sandbox ids
	runtimes map[string]string   // sandbox -> runtime
	running  map[string]int      // node -> running; missing means len(owned)
	unknown  map[string]bool     // running not known for this node
	cordoned map[string]bool
	deleted  map[string]bool
	queries  []string

	noCordonRoute bool
	fail          map[string]int // "METHOD path" -> fail this many times with 500
	failOnCall    map[string]int // "METHOD path" -> fail only the Nth call
	dropOnCall    map[string]int // "METHOD path" -> drop the connection on the Nth call
	status503     map[string]int // "METHOD path" -> answer 503 this many times
	membership403 map[string]int // "METHOD path" -> answer the leader's plain-text membership 403 this many times
	calls         map[string]int
	slowNodeGet   time.Duration
	drainRunning  bool // each node GET lowers running by one
	busy          map[string]bool
	migrated      []string
	movable       map[string][]string // node -> recreate-policy sandboxes evacuate moves
	// held is, per node, a sandbox the leader holds back ("not moved") for
	// this many passes before it moves it: no worker could take it yet.
	held map[string]map[string]int
	// frozen is, per node, a sandbox from before the cell's restore the
	// leader counts as frozen for this many passes; then it is confirmed
	// and moves.
	frozen map[string]map[string]int
	// script is, per node, what each evacuate pass says of the node's one
	// sandbox, in order: why it failed or is not moved, or "" once it moves.
	script      map[string][]string
	evacuations int
	badMember   bool
	badNode     bool
	// inFlight is, per node, creates on their way to it; each node GET
	// lowers it by one, as a create finishes.
	inFlight map[string]int
}

func newFakeCluster(t *testing.T) *fakeCluster {
	f := &fakeCluster{t: t, owned: map[string][]string{}, runtimes: map[string]string{}, running: map[string]int{},
		unknown: map[string]bool{}, cordoned: map[string]bool{}, deleted: map[string]bool{}, fail: map[string]int{}, busy: map[string]bool{},
		failOnCall: map[string]int{}, calls: map[string]int{}, dropOnCall: map[string]int{}, status503: map[string]int{},
		membership403: map[string]int{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeCluster) addMember(m map[string]any) { f.members = append(f.members, m) }

func (f *fakeCluster) member(id string) map[string]any {
	for _, m := range f.members {
		if m["node_id"] == id {
			return m
		}
	}
	return nil
}

func writeFakeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeCluster) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries = append(f.queries, r.Method+" "+r.URL.RequestURI())
	if r.URL.Path == "/health" {
		writeFakeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": "v9.9.9"})
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+agenttoolstest.Token {
		writeFakeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	key := r.Method + " " + r.URL.Path
	f.calls[key]++
	if n := f.dropOnCall[key]; n > 0 && f.calls[key] == n {
		// A load balancer reset: no HTTP answer at all.
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
				return
			}
		}
	}
	if f.membership403[key] > 0 {
		f.membership403[key]--
		http.Error(w, "cluster peer not in membership", http.StatusForbidden)
		return
	}
	if f.status503[key] > 0 {
		f.status503[key]--
		writeFakeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "catching up"})
		return
	}
	if n := f.failOnCall[key]; n > 0 && f.calls[key] == n {
		writeFakeJSON(w, http.StatusInternalServerError, map[string]string{"error": "boom"})
		return
	}
	if f.slowNodeGet > 0 && r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/cluster/nodes/") && f.calls[key] > 1 {
		// Read it before unlocking: the test turns it off while this sleeps.
		d := f.slowNodeGet
		f.mu.Unlock()
		time.Sleep(d)
		f.mu.Lock()
	}
	if f.fail[key] > 0 {
		f.fail[key]--
		writeFakeJSON(w, http.StatusInternalServerError, map[string]string{"error": "boom"})
		return
	}
	path := r.URL.Path
	switch {
	case path == "/v1/cluster/members" && r.Method == http.MethodGet:
		if f.badMember {
			writeFakeJSON(w, http.StatusOK, map[string]any{"members": []any{1}})
			return
		}
		out := []map[string]any{}
		for _, m := range f.members {
			id, _ := m["node_id"].(string)
			if f.deleted[id] {
				continue
			}
			c := map[string]any{}
			for k, v := range m {
				c[k] = v
			}
			if f.cordoned[id] {
				c["drained"] = true
			}
			out = append(out, c)
		}
		writeFakeJSON(w, http.StatusOK, map[string]any{"members": out})
	case path == "/v1/cluster/leader":
		writeFakeJSON(w, http.StatusOK, map[string]string{"leader": f.leader})
	case strings.HasPrefix(path, "/v1/cluster/nodes/"):
		f.serveNode(w, r, strings.TrimPrefix(path, "/v1/cluster/nodes/"))
	case path == "/v1/cluster/wasm-migrate" && r.Method == http.MethodPost:
		var body struct {
			SandboxID    string `json:"sandbox_id"`
			TargetNodeID string `json:"target_node_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		for node, ids := range f.owned {
			f.owned[node] = without(ids, body.SandboxID)
		}
		f.owned[body.TargetNodeID] = append(f.owned[body.TargetNodeID], body.SandboxID)
		f.migrated = append(f.migrated, body.SandboxID+"->"+body.TargetNodeID)
		writeFakeJSON(w, http.StatusOK, map[string]string{"sandbox_id": body.SandboxID})
	case strings.HasPrefix(path, "/v1/sandboxes/"):
		id := strings.TrimPrefix(path, "/v1/sandboxes/")
		if _, ok := f.runtimes[id]; !ok {
			if r.Method == http.MethodDelete {
				// Gone already, placement and all.
				for node, ids := range f.owned {
					f.owned[node] = without(ids, id)
				}
			}
			writeFakeJSON(w, http.StatusNotFound, map[string]string{"error": "sandbox not found"})
			return
		}
		if r.Method == http.MethodDelete {
			delete(f.runtimes, id)
			for node, ids := range f.owned {
				f.owned[node] = without(ids, id)
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		writeFakeJSON(w, http.StatusOK, map[string]string{"id": id, "runtime": f.runtimes[id]})
	default:
		writeFakeJSON(w, http.StatusNotFound, map[string]string{"error": "no route"})
	}
}

func (f *fakeCluster) serveNode(w http.ResponseWriter, r *http.Request, rest string) {
	id, action, _ := strings.Cut(rest, "/")
	m := f.member(id)
	if m == nil && r.Method == http.MethodDelete && action == "" && r.URL.Query().Get("force") == "true" {
		// Since #2650 a forced delete of an ID the cluster has no record
		// of writes its deny, and a repeat finds that deny.
		res := map[string]any{"node_id": id, "denied": true, "no_record": true}
		if f.deleted[id] {
			res = map[string]any{"node_id": id, "denied": true, "already_deleted": true}
		}
		f.deleted[id] = true
		writeFakeJSON(w, http.StatusOK, res)
		return
	}
	if m == nil || f.deleted[id] {
		body := map[string]string{"error": "cluster: unknown node"}
		if f.deleted[id] && r.Method == http.MethodGet && action == "" {
			// A server reads a deleted node as a 404 with the node_deleted
			// code (its delete still answers 200).
			body = map[string]string{"error": "cluster: unknown node: it was deleted", "code": models.ErrorCodeNodeDeleted}
		}
		writeFakeJSON(w, http.StatusNotFound, body)
		return
	}
	switch {
	case r.Method == http.MethodPost && action == "cordon":
		if f.noCordonRoute {
			writeFakeJSON(w, http.StatusNotFound, map[string]string{"error": "no route"})
			return
		}
		f.cordoned[id] = true
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && action == "drain":
		f.cordoned[id] = true
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && action == "uncordon":
		delete(f.cordoned, id)
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && action == "evacuate":
		// One pass moves one sandbox, so drain must call until none is left.
		f.evacuations++
		res := map[string]any{"node_id": id}
		if steps := f.script[id]; len(steps) > 0 {
			sb := f.owned[id][0]
			f.script[id] = steps[1:]
			res["remaining_movable"] = 1
			if steps[0] == "" {
				f.owned[id] = without(f.owned[id], sb)
				res["moved"], res["remaining_movable"] = []string{sb}, 0
			} else {
				res["failed"] = map[string]string{sb: steps[0]}
			}
			writeFakeJSON(w, http.StatusOK, res)
			return
		}
		if fz := f.frozen[id]; len(fz) > 0 {
			var moved []string
			n := 0
			for sb, left := range fz {
				if left > 0 {
					fz[sb] = left - 1
					n++
					continue
				}
				delete(fz, sb)
				f.owned[id] = without(f.owned[id], sb)
				moved = append(moved, sb)
			}
			res["moved"], res["frozen"], res["remaining_movable"] = moved, n, 0
			writeFakeJSON(w, http.StatusOK, res)
			return
		}
		if held := f.held[id]; len(held) > 0 {
			failed := map[string]string{}
			var moved []string
			for sb, n := range held {
				if n > 0 {
					held[sb] = n - 1
					failed[sb] = "not moved: no other worker can restore its memory"
					continue
				}
				delete(held, sb)
				f.owned[id] = without(f.owned[id], sb)
				moved = append(moved, sb)
			}
			res["moved"], res["failed"], res["remaining_movable"] = moved, failed, 0
			writeFakeJSON(w, http.StatusOK, res)
			return
		}
		if left := f.movable[id]; len(left) > 0 {
			moved := left[0]
			f.movable[id] = left[1:]
			f.owned[id] = without(f.owned[id], moved)
			res["moved"] = []string{moved}
			if len(left) > 1 {
				res["failed"] = map[string]string{left[1]: "release on " + id + ": busy"}
			}
		}
		res["remaining_movable"] = len(f.movable[id])
		writeFakeJSON(w, http.StatusOK, res)
	case r.Method == http.MethodDelete && action == "":
		if f.busy[id] {
			writeFakeJSON(w, http.StatusConflict, map[string]string{"error": "cluster: node is alive and still owns sandboxes"})
			return
		}
		f.deleted[id] = true
		writeFakeJSON(w, http.StatusOK, map[string]any{"node_id": id, "denied": true, "force": r.URL.Query().Get("force") == "true"})
	case r.Method == http.MethodGet && action == "":
		if f.badNode {
			writeFakeJSON(w, http.StatusOK, []int{1})
			return
		}
		detail := map[string]any{}
		for k, v := range m {
			detail[k] = v
		}
		owned := f.owned[id]
		running, ok := f.running[id]
		if !ok {
			running = len(owned)
		}
		if f.drainRunning && running > 0 {
			f.running[id] = running - 1
		}
		detail["drained"] = f.cordoned[id]
		detail["sandboxes_owned"] = len(owned)
		detail["sandboxes_running"] = running
		detail["running_known"] = !f.unknown[id]
		if n := f.inFlight[id]; n > 0 {
			detail["creates_in_flight"] = n
			f.inFlight[id] = n - 1
		}
		if limit, _ := strconv.Atoi(r.URL.Query().Get("sandboxes")); limit > 0 {
			ids := append([]string(nil), owned...)
			sort.Strings(ids)
			detail["sandbox_ids"] = ids
		}
		writeFakeJSON(w, http.StatusOK, detail)
	default:
		writeFakeJSON(w, http.StatusNotFound, map[string]string{"error": "no route"})
	}
}

func without(list []string, s string) []string {
	out := list[:0:0]
	for _, v := range list {
		if v != s {
			out = append(out, v)
		}
	}
	return out
}

func (f *fakeCluster) sawQuery(q string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, got := range f.queries {
		if got == q {
			return true
		}
	}
	return false
}

// standardFleet is a server leader, a cordoned KVM worker with a heartbeat,
// a confidential Nitro worker in split mode that is down (its last
// heartbeat still names what it offers), and a member on a build without
// role, version or privilege mode.
func standardFleet(t *testing.T) (*harness, *fakeCluster) {
	f := newFakeCluster(t)
	f.leader = "srv-a"
	f.addMember(map[string]any{"node_id": "srv-a", "role": "server", "alive": true, "version": "v0.6.12", "voter": true, "leader": true,
		"api_url": "https://srv-a:21212", "fsm_ops_version": 11, "capacity": map[string]any{}})
	f.addMember(map[string]any{"node_id": "wkr-1", "role": "worker", "alive": true, "version": "v0.6.12", "api_url": "https://wkr-1:21212",
		"zone": "az-1", "labels": map[string]string{"zone": "az-1", "gpu": "a10"}, "fsm_ops_version": 11, "node_name": "worker one",
		"internal_url": "https://wkr-1:7002", "data_plane_host": "10.0.0.11",
		"capacity": map[string]any{"host_cpu_cores": 8, "host_memory_total_mb": 8192, "reserved_cpu": 2, "cpu_budget": 8,
			"reserved_memory_mb": 1024, "memory_budget_mb": 4096, "sandboxes_active": 3, "parked_slots": 1,
			"supported_runtimes": []string{"docker", "gvisor", "firecracker"}, "privilege_mode": "single"}})
	f.addMember(map[string]any{"node_id": "wkr-2", "role": "worker", "alive": false, "version": "v0.6.11", "api_url": "https://wkr-2:21212",
		"capacity_stale": true, "fsm_ops_version": 10, "capacity": map[string]any{"host_cpu_cores": 8,
			"supported_runtimes": []string{"docker", "firecracker-nitro"}, "confidential_guests": true, "privilege_mode": "split"}})
	f.addMember(map[string]any{"node_id": "old-1", "alive": true, "api_url": "https://old-1:21212", "capacity": map[string]any{}})
	f.cordoned["wkr-1"] = true
	h := newHarness(t)
	h.env["SB_API_URL"] = f.srv.URL
	h.app.pollEvery = time.Millisecond
	return h, f
}

func (h *harness) transcript(code int) string {
	return fmt.Sprintf("exit %d\n--- stdout\n%s--- stderr\n%s", code, h.stdout.String(), h.stderr.String())
}

func TestGetNodesOutputs(t *testing.T) {
	h, f := standardFleet(t)
	for _, tc := range []struct {
		args   []string
		golden string
	}{
		{[]string{"get", "nodes"}, "get-nodes"},
		{[]string{"get", "no", "-o", "wide"}, "get-nodes-wide"},
		{[]string{"get", "nodes", "-o", "name"}, "get-nodes-name"},
		{[]string{"get", "node", "wkr-1", "-o", "json"}, "get-node-json"},
		{[]string{"get", "nodes", "srv-a", "wkr-2", "--output", "yaml"}, "get-nodes-yaml"},
		{[]string{"get", "--json", "nodes", "old-1"}, "get-node-old-json"},
	} {
		code := h.run(tc.args...)
		if code != exitOK {
			t.Fatalf("%v = %d %s", tc.args, code, h.stderr.String())
		}
		checkGoldenIn(t, "nodes", tc.golden+".golden", h.transcript(code))
	}
	// --json on a list prints {"nodes":[...]} with the server's objects.
	if code := h.run("get", "nodes", "--json"); code != exitOK {
		t.Fatal(h.stderr.String())
	}
	var list struct {
		Nodes []map[string]any `json:"nodes"`
	}
	h.jsonOut(&list)
	if len(list.Nodes) != 4 || list.Nodes[0]["node_id"] != "old-1" {
		t.Fatalf("list = %+v", list)
	}
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"get", "nodes", "missing"}, exitError, `node "missing" not found`},
		{[]string{"get", "nodes", "-o", "bogus"}, exitUsage, "-o must be wide, json, yaml or name"},
		{[]string{"get", "box", "-o", "json"}, exitUsage, "-o is for kinds"},
	} {
		if code := h.run(tc.args...); code != tc.code || !strings.Contains(h.stderr.String(), tc.want) {
			t.Fatalf("%v = %d %q", tc.args, code, h.stderr.String())
		}
	}
	f.members = nil
	if code := h.run("get", "nodes"); code != exitOK || !strings.Contains(h.stderr.String(), "no nodes") || h.stdout.String() != "" {
		t.Fatalf("empty = %d %q %q", code, h.stdout.String(), h.stderr.String())
	}
	f.badMember = true
	if code := h.run("get", "nodes"); code != exitError || !strings.Contains(h.stderr.String(), "unreadable member") {
		t.Fatalf("bad member = %d %q", code, h.stderr.String())
	}
	f.badMember = false
	f.fail["GET /v1/cluster/members"] = 1
	if code := h.run("get", "nodes", "--json"); code != exitError || h.errorEnvelope().HTTPStatus != 500 {
		t.Fatalf("members failure = %d %q", code, h.stderr.String())
	}
}

func TestNodeRecordRole(t *testing.T) {
	for _, tc := range []struct {
		name string
		rec  nodeRecord
		want string
	}{
		{"gossiped role", nodeRecord{Role: "worker", Alive: true}, "worker"},
		{"gossiped role, now dead", nodeRecord{Role: "worker"}, "worker"},
		{"older build, alive", nodeRecord{Alive: true}, "mixed"},
		{"dropped from gossip", nodeRecord{SandboxesOwned: 3}, "unknown"},
	} {
		if got := tc.rec.role(); got != tc.want {
			t.Errorf("%s: role() = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestDescribeNode(t *testing.T) {
	h, f := standardFleet(t)
	f.owned["wkr-1"] = []string{"sb-1", "sb-2"}
	f.running["wkr-1"] = 1
	if code := h.run("describe", "node", "wkr-1"); code != exitOK {
		t.Fatal(h.stderr.String())
	}
	checkGoldenIn(t, "nodes", "describe-node.golden", h.transcript(exitOK))
	f.unknown["wkr-2"] = true
	f.owned["wkr-2"] = []string{"sb-9"}
	if code := h.run("describe", "nodes", "wkr-2"); code != exitOK || !strings.Contains(h.stdout.String(), "unknown (no fresh capacity heartbeat; at most 1)") {
		t.Fatalf("unknown running = %q", h.stdout.String())
	}
	if code := h.run("describe", "no", "srv-a", "-o", "yaml"); code != exitOK || !strings.Contains(h.stdout.String(), "node_id: srv-a") {
		t.Fatalf("yaml = %q", h.stdout.String())
	}
	if code := h.run("describe", "node", "srv-a", "--json"); code != exitOK {
		t.Fatal(h.stderr.String())
	}
	var obj map[string]any
	h.jsonOut(&obj)
	if obj["node_id"] != "srv-a" || obj["sandboxes_owned"] != float64(0) {
		t.Fatalf("json = %+v", obj)
	}
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"describe", "node", "ghost"}, exitError, `node "ghost" not found`},
		{[]string{"describe"}, exitUsage, "expected a kind and a name"},
		// Not a kind: a sandbox (Phase 4), which takes one name.
		{[]string{"describe", "pod", "x"}, exitUsage, "expected one sandbox name"},
		{[]string{"describe", "node"}, exitUsage, "expected one node name"},
		{[]string{"describe", "node", "a", "-o", "wide"}, exitUsage, "-o must be json or yaml"},
		{[]string{"describe", "--nope"}, exitUsage, "nope"},
	} {
		if code := h.run(tc.args...); code != tc.code || !strings.Contains(h.stderr.String(), tc.want) {
			t.Fatalf("%v = %d %q", tc.args, code, h.stderr.String())
		}
	}
	f.badNode = true
	if code := h.run("describe", "node", "wkr-1"); code != exitError || !strings.Contains(h.stderr.String(), "unreadable node") {
		t.Fatalf("bad node = %d %q", code, h.stderr.String())
	}
}

// unknownCAKey is the row for a server that sends no ck. That is an older
// build, or a record cut to fit gossip's 512 bytes, where ck goes first:
// at the operator's name bound a server's record is 558 bytes whole and
// 506 sent without node_name and ck. So the row never blames the build
// alone.
const unknownCAKey = "unknown (an older build, or its gossip record is too long to carry it)"

// TestDescribeNodeCAKey: the "CA key:" row (#2473) says whether a server
// holds the cluster CA key, and how to fix one that does not.
func TestDescribeNodeCAKey(t *testing.T) {
	yes, no := true, false
	for _, tc := range []struct {
		name string
		rec  nodeRecord
		want string
	}{
		{"server holds it", nodeRecord{Role: "server", CAKeyHeld: &yes}, "held"},
		{"server lacks it", nodeRecord{Role: "server", CAKeyHeld: &no}, "missing (run sudo sandboxd adopt on this server)"},
		{"server and worker lacks it", nodeRecord{Role: "server,worker", CAKeyHeld: &no}, "missing (run sudo sandboxd adopt on this server)"},
		{"server says nothing", nodeRecord{Role: "server"}, unknownCAKey},
		{"server and worker says nothing", nodeRecord{Role: "worker,server"}, unknownCAKey},
		{"older build: no role", nodeRecord{Alive: true}, unknownCAKey},
		{"new server, ck cut for size", nodeRecord{Role: "server", Version: "v0.8.0"}, unknownCAKey},
		// External CA: by design, on every node, a worker's included.
		{"external-CA server", nodeRecord{Role: "server", ExternalCA: true}, "none: an external CA signs (no node holds a key)"},
		{"external-CA worker", nodeRecord{Role: "worker", ExternalCA: true}, "none: an external CA signs (no node holds a key)"},
		{"worker", nodeRecord{Role: "worker"}, "-"},
		{"gateway", nodeRecord{Role: "ingress"}, "-"},
		{"gone from gossip", nodeRecord{}, "-"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.rec.caKey(); got != tc.want {
				t.Fatalf("caKey = %q, want %q", got, tc.want)
			}
		})
	}
	h, f := standardFleet(t)
	f.addMember(map[string]any{"node_id": "srv-b", "role": "server", "alive": true, "api_url": "https://srv-b:21212",
		"ca_key_held": false, "capacity": map[string]any{}})
	if code := h.run("describe", "node", "srv-b"); code != exitOK {
		t.Fatal(h.stderr.String())
	}
	if out := h.stdout.String(); !strings.Contains(out, "CA key:             missing (run sudo sandboxd adopt on this server)\n") {
		t.Fatalf("describe srv-b = %s", out)
	}
	if code := h.run("describe", "node", "srv-a"); code != exitOK || !strings.Contains(h.stdout.String(), "CA key:             unknown") {
		t.Fatalf("describe srv-a = %d %s", code, h.stdout.String())
	}
	f.addMember(map[string]any{"node_id": "srv-x", "role": "server", "alive": true, "api_url": "https://srv-x:21212",
		"external_ca": true, "capacity": map[string]any{}})
	if code := h.run("describe", "node", "srv-x"); code != exitOK || !strings.Contains(h.stdout.String(), "CA key:             none: an external CA signs") {
		t.Fatalf("describe srv-x = %d %s", code, h.stdout.String())
	}
}

func TestCordonAndUncordon(t *testing.T) {
	h, f := standardFleet(t)
	if code := h.run("cordon", "srv-a", "wkr-2"); code != exitOK || h.stdout.String() != "node/srv-a cordoned\nnode/wkr-2 cordoned\n" {
		t.Fatalf("cordon = %d %q %q", code, h.stdout.String(), h.stderr.String())
	}
	if !f.cordoned["srv-a"] || !f.cordoned["wkr-2"] {
		t.Fatal("cordon did not reach the server")
	}
	if code := h.run("uncordon", "wkr-2", "--json"); code != exitOK {
		t.Fatal(h.stderr.String())
	}
	var res map[string]any
	h.jsonOut(&res)
	if res["node_id"] != "wkr-2" || res["cordoned"] != false || f.cordoned["wkr-2"] {
		t.Fatalf("uncordon = %+v", res)
	}
	// A server older than the cordon route: drain is the same mark.
	f.noCordonRoute = true
	if code := h.run("cordon", "old-1"); code != exitOK || !f.cordoned["old-1"] || !f.sawQuery("POST /v1/cluster/nodes/old-1/drain") {
		t.Fatalf("fallback cordon = %d %q", code, h.stderr.String())
	}
	// One failure is reported and the rest still run; exit 1.
	if code := h.run("uncordon", "ghost", "srv-a"); code != exitError || !strings.Contains(h.stdout.String(), "node/srv-a uncordoned") {
		t.Fatalf("partial = %d %q %q", code, h.stdout.String(), h.stderr.String())
	}
	if code := h.run("cordon"); code != exitUsage {
		t.Fatalf("no name = %d", code)
	}
	if code := h.run("uncordon", "--bad"); code != exitUsage {
		t.Fatalf("bad flag = %d", code)
	}
}

func TestDrainWaitsUntilNothingRuns(t *testing.T) {
	h, f := standardFleet(t)
	f.running["wkr-2"] = 3
	f.drainRunning = true
	if code := h.run("drain", "wkr-2", "--timeout", "1m"); code != exitOK {
		t.Fatalf("drain = %d %q", code, h.stderr.String())
	}
	if h.stdout.String() != "node/wkr-2 cordoned\nnode/wkr-2 drained\n" || !strings.Contains(h.stderr.String(), "2 sandbox(es) left") {
		t.Fatalf("drain output = %q / %q", h.stdout.String(), h.stderr.String())
	}
	if !f.cordoned["wkr-2"] {
		t.Fatal("drain did not cordon")
	}
}

// A node with nothing running yet, but creates on their way to it, is not
// drained: each becomes a sandbox there within seconds, and a node deleted
// next cut them off (live, EKS, 2026-12-18: five creates got a 502).
func TestDrainWaitsForCreatesOnTheirWay(t *testing.T) {
	h, f := standardFleet(t)
	f.running["wkr-2"] = 0
	f.inFlight = map[string]int{"wkr-2": 2}
	if code := h.run("drain", "wkr-2", "--timeout", "1m"); code != exitOK {
		t.Fatalf("drain = %d %q", code, h.stderr.String())
	}
	if h.stdout.String() != "node/wkr-2 cordoned\nnode/wkr-2 drained\n" || !strings.Contains(h.stderr.String(), "0 sandbox(es) left, 1 create(s) on their way") {
		t.Fatalf("drain output = %q / %q", h.stdout.String(), h.stderr.String())
	}
	if f.inFlight["wkr-2"] != 0 {
		t.Fatalf("drained with %d create(s) on their way", f.inFlight["wkr-2"])
	}
}

func TestDrainDeleteSandboxesAndMigrate(t *testing.T) {
	h, f := standardFleet(t)
	f.owned["wkr-1"] = []string{"sb-wasm", "sb-box", "sb-gone"}
	f.runtimes = map[string]string{"sb-wasm": "wasm", "sb-box": "docker"}
	f.owned["srv-a"] = nil
	f.fail["DELETE /v1/sandboxes/sb-box"] = 1 // retried on the next poll
	// srv-a is a server and wkr-1 the drained node; old-1 is the only ready,
	// uncordoned, sandbox-capable target (an empty role reads as mixed).
	if code := h.run("drain", "wkr-1", "--migrate", "--delete-sandboxes", "--json"); code != exitOK {
		t.Fatalf("drain = %d %q", code, h.stderr.String())
	}
	var res struct {
		Drained  bool     `json:"drained"`
		Migrated []string `json:"migrated"`
		Deleted  []string `json:"deleted"`
	}
	h.jsonOut(&res)
	if !res.Drained || strings.Join(res.Migrated, ",") != "sb-wasm" || strings.Join(res.Deleted, ",") != "sb-gone,sb-box" {
		t.Fatalf("drain result = %+v", res)
	}
	if strings.Join(f.migrated, ",") != "sb-wasm->old-1" {
		t.Fatalf("migrated = %v", f.migrated)
	}
	if h.stderr.String() != "" {
		t.Fatalf("--json must keep progress notes off stderr: %q", h.stderr.String())
	}

	// No ready target for a WASM sandbox.
	f.owned["wkr-1"] = []string{"sb-w2"}
	f.runtimes["sb-w2"] = "wasm"
	f.cordoned["old-1"] = true
	if code := h.run("drain", "wkr-1", "--migrate"); code != exitError || !strings.Contains(h.stderr.String(), "no ready, uncordoned worker") {
		t.Fatalf("no target = %d %q", code, h.stderr.String())
	}
	// A failed migration is reported and the drain goes on; so is a
	// failed delete, which the next poll retries.
	delete(f.cordoned, "old-1")
	f.fail["POST /v1/cluster/wasm-migrate"] = 1
	f.fail["DELETE /v1/sandboxes/sb-w2"] = 1
	code := h.run("drain", "wkr-1", "--migrate", "--delete-sandboxes")
	if code != exitOK || !strings.Contains(h.stderr.String(), "migrating sandbox sb-w2 failed") ||
		!strings.Contains(h.stderr.String(), "deleting sandbox sb-w2 failed (retrying)") || !strings.Contains(h.stderr.String(), "deleted sandbox sb-w2") {
		t.Fatalf("failed migration = %d %q", code, h.stderr.String())
	}
}

func TestDrainFailures(t *testing.T) {
	h, f := standardFleet(t)
	f.running["srv-a"] = 1
	if code := h.run("drain", "srv-a", "--timeout", "30ms", "--json"); code != exitError {
		t.Fatalf("timeout = %d", code)
	}
	// The deadline may land between polls ("still has 1 sandbox(es)") or
	// during a node read on a loaded machine ("still has sandboxes"); both
	// are the same timeout.
	if e := h.errorEnvelope(); e.Code != agenttools.CodeTimeout || !strings.Contains(e.Message, "node srv-a still has") || !strings.Contains(e.Message, "after 30ms") {
		t.Fatalf("timeout envelope = %+v", e)
	}
	if !f.cordoned["srv-a"] {
		t.Fatal("a timed-out drain must leave the node cordoned")
	}
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"drain", "ghost"}, exitError, `node "ghost" not found`},
		{[]string{"drain"}, exitUsage, "expected one node name"},
		{[]string{"drain", "a", "b"}, exitUsage, "expected one node name"},
		{[]string{"drain", "a", "--timeout", "-1s"}, exitUsage, "must not be negative"},
		{[]string{"drain", "a", "--nope"}, exitUsage, "nope"},
	} {
		if code := h.run(tc.args...); code != tc.code || !strings.Contains(h.stderr.String(), tc.want) {
			t.Fatalf("%v = %d %q", tc.args, code, h.stderr.String())
		}
	}
	f.fail["POST /v1/cluster/nodes/wkr-2/cordon"] = 1
	if code := h.run("drain", "wkr-2"); code != exitError {
		t.Fatalf("cordon failure = %d", code)
	}
	// The node read fails mid-wait for a reason that is not the deadline.
	f.running["wkr-2"] = 1
	f.mu.Lock()
	f.fail["GET /v1/cluster/nodes/wkr-2"] = 0
	f.mu.Unlock()
	go func() {
		time.Sleep(20 * time.Millisecond)
		f.mu.Lock()
		f.fail["GET /v1/cluster/nodes/wkr-2"] = 1000
		f.mu.Unlock()
	}()
	if code := h.run("drain", "wkr-2", "--timeout", "0"); code != exitError || !strings.Contains(h.stderr.String(), "boom") {
		t.Fatalf("read failure = %d %q", code, h.stderr.String())
	}
	f.mu.Lock()
	f.fail = map[string]int{}
	f.mu.Unlock()
	// The deadline passes during a node read.
	if err := drainTimeout("n", time.Second, -1, 0); !strings.Contains(err.Error(), "still has sandboxes after 1s") {
		t.Fatalf("drainTimeout = %v", err)
	}
	// --migrate needs the node's sandbox list and the member list.
	f.fail["GET /v1/cluster/members"] = 1
	if code := h.run("drain", "wkr-2", "--migrate"); code != exitError {
		t.Fatalf("members failure during migrate = %d", code)
	}
}

func TestDeleteNodeVerb(t *testing.T) {
	h, f := standardFleet(t)
	if code := h.run("delete", "node", "wkr-2"); code != exitOK || h.stdout.String() != "node \"wkr-2\" deleted\n" {
		t.Fatalf("delete = %d %q %q", code, h.stdout.String(), h.stderr.String())
	}
	// Already gone is success: a retry never fails on its own success.
	if code := h.run("delete", "nodes", "wkr-2", "--json"); code != exitOK {
		t.Fatalf("repeat delete = %d %q", code, h.stderr.String())
	}
	var res map[string]any
	h.jsonOut(&res)
	if res["already_gone"] != true {
		t.Fatalf("repeat result = %+v", res)
	}
	// A deleted node's 404 carries the node_deleted code, for the operator.
	// To a person and a script it is still not found: the code a script
	// matches stays not_found, and only the words say why.
	if code := h.run("describe", "node", "wkr-2"); code != exitError || !strings.Contains(h.stderr.String(), `node "wkr-2" not found: it was deleted`) {
		t.Fatalf("describe a deleted node = %d %q", code, h.stderr.String())
	}
	if code := h.run("describe", "node", "wkr-2", "--json"); code != exitError || h.errorEnvelope().Code != agenttools.CodeNotFound {
		t.Fatalf("describe a deleted node --json = %d %q", code, h.stdout.String()+h.stderr.String())
	}
	if code := h.run("delete", "no", "old-1", "--force", "--json"); code != exitOK || !f.sawQuery("DELETE /v1/cluster/nodes/old-1?force=true") {
		t.Fatalf("force = %d %q", code, h.stderr.String())
	}
	// A forced delete of an ID the cluster has no record of says it wrote
	// only a deny, so a typo shows; a repeat reads as a plain delete.
	if code := h.run("delete", "node", "wkr-typo", "--force"); code != exitOK ||
		h.stdout.String() != "node \"wkr-typo\" denied: the cluster had no record of it, so only a deny was written. The ID is refused for about 90 days, or until a node joins again with it. Check the name if you did not expect this.\n" {
		t.Fatalf("forced delete of an unknown id = %d %q %q", code, h.stdout.String(), h.stderr.String())
	}
	if code := h.run("delete", "node", "wkr-typo", "--force"); code != exitOK || h.stdout.String() != "node \"wkr-typo\" deleted\n" {
		t.Fatalf("repeat = %d %q", code, h.stdout.String())
	}
	if code := h.run("delete", "node", "wkr-typo2", "--force", "--json"); code != exitOK {
		t.Fatalf("--json = %d %q", code, h.stderr.String())
	}
	res = nil
	h.jsonOut(&res)
	if res["no_record"] != true || res["denied"] != true {
		t.Fatalf("--json result = %+v", res)
	}
	f.busy["wkr-1"] = true
	if code := h.run("delete", "node", "wkr-1", "srv-a"); code != exitError || !strings.Contains(h.stdout.String(), `node "srv-a" deleted`) {
		t.Fatalf("partial delete = %d %q %q", code, h.stdout.String(), h.stderr.String())
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"delete"}, "expected a kind and a name"},
		{[]string{"delete", "pod", "box"}, `unknown kind "pod"`},
		{[]string{"delete", "node"}, "name at least one node"},
	} {
		if code := h.run(tc.args...); code != exitUsage || !strings.Contains(h.stderr.String(), tc.want) {
			t.Fatalf("%v = %d %q", tc.args, code, h.stderr.String())
		}
	}
}

func TestClusterInfo(t *testing.T) {
	h, f := standardFleet(t)
	if code := h.run("cluster-info"); code != exitOK {
		t.Fatal(h.stderr.String())
	}
	checkGoldenIn(t, "nodes", "cluster-info.golden", strings.ReplaceAll(h.transcript(exitOK), f.srv.URL, "URL"))
	if code := h.run("cluster-info", "--json"); code != exitOK {
		t.Fatal(h.stderr.String())
	}
	var info map[string]any
	h.jsonOut(&info)
	if info["leader"] != "srv-a" || info["members"] != float64(4) || info["voters"] != float64(1) || info["fsm_ops_version"] != float64(0) {
		t.Fatalf("info = %+v", info)
	}
	f.leader = ""
	if code := h.run("cluster-info"); code != exitOK || !strings.Contains(h.stdout.String(), "Cluster mode is off") {
		t.Fatalf("single node = %q", h.stdout.String())
	}
	for _, route := range []string{"GET /v1/cluster/leader", "GET /v1/cluster/members"} {
		f.fail[route] = 1
		if code := h.run("cluster-info"); code != exitError {
			t.Fatalf("%s failure = %d", route, code)
		}
	}
	if code := h.run("cluster-info", "extra"); code != exitUsage {
		t.Fatal("extra arg")
	}
	if code := h.run("cluster-info", "--nope"); code != exitUsage {
		t.Fatal("bad flag")
	}
	h.env["SB_API_URL"] = "http://127.0.0.1:1"
	if code := h.run("cluster-info"); code != exitError {
		t.Fatal("unreachable")
	}
	delete(h.env, "SB_PAT_TOKEN")
	delete(h.env, "SB_API_URL")
	h.env["XDG_CONFIG_HOME"] = t.TempDir()
	if code := h.run("cluster-info"); code != exitError || !strings.Contains(h.stderr.String(), "not logged in") {
		t.Fatalf("no login = %d %q", code, h.stderr.String())
	}
}

func TestVersionServerIsOptIn(t *testing.T) {
	h, f := standardFleet(t)
	// Plain version never asks the server (TestVersionOutputUnchanged pins
	// its exact output).
	if code := h.run("version"); code != exitOK || h.stdout.String() != versionString()+"\n" || len(f.queries) != 0 {
		t.Fatalf("plain version = %d %q (queries %v)", code, h.stdout.String(), f.queries)
	}
	if code := h.run("version", "--server"); code != exitOK || h.stdout.String() != "Client Version: "+versionString()+"\nServer Version: v9.9.9\n" {
		t.Fatalf("--server = %d %q %q", code, h.stdout.String(), h.stderr.String())
	}
	for _, args := range [][]string{{"version", "-o", "json"}, {"version", "--server", "--json"}, {"version", "--output", "json"}} {
		if code := h.run(args...); code != exitOK {
			t.Fatalf("%v = %d %q", args, code, h.stderr.String())
		}
		var v map[string]string
		h.jsonOut(&v)
		if len(v) != 2 || v["client"] != versionString() || v["server"] != "v9.9.9" {
			t.Fatalf("%v = %+v", args, v)
		}
	}
	if code := h.run("version", "-o", "yaml"); code != exitUsage || !strings.Contains(h.stderr.String(), "-o must be json") {
		t.Fatalf("-o yaml = %d %q", code, h.stderr.String())
	}
	if code := h.run("version", "--nope"); code != exitUsage {
		t.Fatal("bad flag")
	}
	// Asked for and unreachable: the client's half, the error, exit 1.
	h.env["SB_API_URL"] = "http://127.0.0.1:1"
	if code := h.run("version", "--server"); code != exitError || h.stdout.String() != "Client Version: "+versionString()+"\n" || h.stderr.String() == "" {
		t.Fatalf("unreachable --server = %d %q %q", code, h.stdout.String(), h.stderr.String())
	}
	if code := h.run("version", "-o", "json"); code != exitError {
		t.Fatalf("unreachable -o json = %d", code)
	}
	var v map[string]string
	h.jsonOut(&v)
	if len(v) != 1 || v["client"] != versionString() {
		t.Fatalf("unreachable -o json = %+v", v)
	}
	// No login: the same, and plain version still works.
	delete(h.env, "SB_PAT_TOKEN")
	delete(h.env, "SB_API_URL")
	h.env["XDG_CONFIG_HOME"] = t.TempDir()
	if code := h.run("version", "--server"); code != exitError || !strings.Contains(h.stderr.String(), "not logged in") {
		t.Fatalf("no login --server = %d %q", code, h.stderr.String())
	}
	if code := h.run("version"); code != exitOK || h.stderr.String() != "" {
		t.Fatalf("no login plain = %d %q", code, h.stderr.String())
	}
}

func TestNodeHelpers(t *testing.T) {
	if got := percent(1, 0, true); got != "-" {
		t.Fatalf("percent with no budget = %q", got)
	}
	if got := nodeNotFound(fmt.Errorf("plain"), "x"); got.Error() != "plain" {
		t.Fatalf("non-404 changed: %v", got)
	}
	if _, ok := outputFormat(&commonFlags{}, "", "json"); !ok {
		t.Fatal("no -o is fine")
	}
	if idsIf(false) != 0 || idsIf(true) != nodeSandboxIDPage {
		t.Fatal("idsIf")
	}
	if kind, ok := lookupKind("NODES"); !ok || kind != kindNode {
		t.Fatal("kinds are case-insensitive")
	}
}

// TestNodeOffers: what `get nodes -o wide` and `describe node` say a node
// offers (plan §11). The backend follows from the Firecracker runtime the
// node offers, so it needs no heartbeat field; a node on an older build
// sends no privilege mode and shows "-", as one with no heartbeat shows no
// runtimes.
func TestNodeOffers(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		runtimes                     []string
		confidential                 bool
		mode                         string
		wantRuntimes, wantBackend    string
		wantPrivilege, wantDescribed string
	}{
		{name: "an older build", wantRuntimes: "-", wantBackend: "-", wantPrivilege: "-", wantDescribed: "-"},
		{name: "gVisor only", runtimes: []string{"gvisor"}, mode: "split",
			wantRuntimes: "gvisor", wantBackend: "-", wantPrivilege: "split", wantDescribed: "-"},
		{name: "KVM", runtimes: []string{"docker", "gvisor", "firecracker"}, mode: "single",
			wantRuntimes: "docker,gvisor,firecracker", wantBackend: "kvm", wantPrivilege: "single", wantDescribed: "kvm"},
		{name: "confidential Nitro", runtimes: []string{"docker", "firecracker-nitro"}, confidential: true, mode: "single",
			wantRuntimes: "docker,firecracker-nitro", wantBackend: "nitro", wantPrivilege: "single", wantDescribed: "nitro (confidential guests)"},
		{name: "pod mode", runtimes: []string{"gvisor", "docker"}, mode: "pod",
			wantRuntimes: "gvisor,docker", wantBackend: "-", wantPrivilege: "pod", wantDescribed: "-"},
		// SB_HOST_RUNTIMES can list a name twice; the backend is named once.
		{name: "a name listed twice", runtimes: []string{"firecracker", "firecracker"},
			wantRuntimes: "firecracker,firecracker", wantBackend: "kvm", wantPrivilege: "-", wantDescribed: "kvm"},
	} {
		var n nodeRecord
		n.Capacity.SupportedRuntimes, n.Capacity.ConfidentialGuests, n.Capacity.PrivilegeMode = tc.runtimes, tc.confidential, tc.mode
		if got := n.runtimes(); got != tc.wantRuntimes {
			t.Errorf("%s: runtimes = %q, want %q", tc.name, got, tc.wantRuntimes)
		}
		if got := n.backend(); got != tc.wantBackend {
			t.Errorf("%s: backend = %q, want %q", tc.name, got, tc.wantBackend)
		}
		if got := n.privilege(); got != tc.wantPrivilege {
			t.Errorf("%s: privilege = %q, want %q", tc.name, got, tc.wantPrivilege)
		}
		if got := backendDetail(n); got != tc.wantDescribed {
			t.Errorf("%s: described backend = %q, want %q", tc.name, got, tc.wantDescribed)
		}
	}
}

func TestDrainEdges(t *testing.T) {
	h, f := standardFleet(t)
	// The default poll interval: a node already empty never waits on it.
	h.app.pollEvery = 0
	if code := h.run("drain", "old-1"); code != exitOK || !strings.HasSuffix(h.stdout.String(), "node/old-1 drained\n") {
		t.Fatalf("empty node = %d %q %q", code, h.stdout.String(), h.stderr.String())
	}
	h.app.pollEvery = time.Millisecond
	// The deadline passes while a node read is in flight.
	f.running["srv-a"] = 1
	f.slowNodeGet = 200 * time.Millisecond
	if code := h.run("drain", "srv-a", "--timeout", "50ms", "--json"); code != exitError || h.errorEnvelope().Code != agenttools.CodeTimeout {
		t.Fatalf("deadline mid-read = %d %q", code, h.stderr.String())
	}
	f.mu.Lock()
	f.slowNodeGet = 0
	f.mu.Unlock()
	// The deadline passes while drain waits between polls: the poll is
	// longer than the timeout, so the read is done before it passes. This
	// pins the case TestDrainFailures reaches only when the deadline lands
	// there.
	h.app.pollEvery = time.Hour
	if code := h.run("drain", "srv-a", "--timeout", "50ms", "--json"); code != exitError ||
		h.errorEnvelope().Code != agenttools.CodeTimeout || !strings.Contains(h.errorEnvelope().Message, "node srv-a still has 1 sandbox(es) after 50ms") {
		t.Fatalf("deadline between polls = %d %q", code, h.stderr.String())
	}
	h.app.pollEvery = time.Millisecond
	// --migrate re-reads the node for its sandbox list; that read can fail.
	f.calls["GET /v1/cluster/nodes/wkr-2"] = 0
	f.failOnCall["GET /v1/cluster/nodes/wkr-2"] = 2
	if code := h.run("drain", "wkr-2", "--migrate"); code != exitError || !strings.Contains(h.stderr.String(), "boom") {
		t.Fatalf("migrate read failure = %d %q", code, h.stderr.String())
	}
	// No login: the cluster call says so.
	delete(h.env, "SB_PAT_TOKEN")
	delete(h.env, "SB_API_URL")
	h.env["XDG_CONFIG_HOME"] = t.TempDir()
	if code := h.run("get", "nodes"); code != exitError || !strings.Contains(h.stderr.String(), "not logged in") {
		t.Fatalf("no login = %d %q", code, h.stderr.String())
	}
}

// A read survives one dropped connection or a 503: GETs are safe to repeat,
// and one reset from a load balancer failed a live describe (UC-612). A
// write is never retried by the CLI, and a 500 is final.
func TestClusterReadsRetryTransientFailures(t *testing.T) {
	old := clusterReadRetryDelays
	clusterReadRetryDelays = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	t.Cleanup(func() { clusterReadRetryDelays = old })

	h, f := standardFleet(t)
	f.dropOnCall["GET /v1/cluster/nodes/wkr-1"] = 1
	if code := h.run("describe", "node", "wkr-1"); code != exitOK {
		t.Fatalf("describe after one reset = %d: %s", code, h.stderr.String())
	}
	f.status503["GET /v1/cluster/members"] = 2
	if code := h.run("get", "nodes"); code != exitOK {
		t.Fatalf("get nodes after two 503s = %d: %s", code, h.stderr.String())
	}
	// A leader that just restarted refuses a forwarded call with a plain-text
	// 403 until gossip catches up: a short outage, retried like a 503.
	f.membership403["GET /v1/cluster/members"] = 2
	if code := h.run("get", "nodes"); code != exitOK {
		t.Fatalf("get nodes after two membership 403s = %d: %s", code, h.stderr.String())
	}
	f.status503["GET /v1/cluster/members"] = 4
	if code := h.run("get", "nodes"); code == exitOK {
		t.Fatal("get nodes after four 503s succeeded, want the retries to give up")
	}
	f.fail["GET /v1/cluster/members"] = 1
	before := f.calls["GET /v1/cluster/members"]
	if code := h.run("get", "nodes"); code == exitOK || f.calls["GET /v1/cluster/members"] != before+1 {
		t.Fatalf("a 500 was retried: code %d, calls %d -> %d", code, before, f.calls["GET /v1/cluster/members"])
	}
	// A delete is idempotent, so a dropped connection is retried (live
	// UC-614: a Caddy reload dropped one in flight).
	f.dropOnCall["DELETE /v1/cluster/nodes/wkr-2"] = 1
	if code := h.run("delete", "node", "wkr-2"); code != exitOK || f.calls["DELETE /v1/cluster/nodes/wkr-2"] != 2 {
		t.Fatalf("delete after one reset = %d (calls %d): %s", code, f.calls["DELETE /v1/cluster/nodes/wkr-2"], h.stderr.String())
	}
	// cordon and uncordon only set or clear a node's mark, so a dropped one
	// or a 503 is retried too (live UC-613: a Caddy reload reset a cordon).
	cordon := "POST /v1/cluster/nodes/wkr-1/cordon"
	before = f.calls[cordon]
	f.dropOnCall[cordon] = before + 1
	if code := h.run("cordon", "wkr-1"); code != exitOK || f.calls[cordon] != before+2 {
		t.Fatalf("cordon after one reset = %d (calls %d -> %d): %s", code, before, f.calls[cordon], h.stderr.String())
	}
	f.status503["POST /v1/cluster/nodes/wkr-1/uncordon"] = 1
	if code := h.run("uncordon", "wkr-1"); code != exitOK {
		t.Fatalf("uncordon after one 503 = %d: %s", code, h.stderr.String())
	}
	// A write that is not idempotent is never retried: a second join token
	// would be a second credential.
	f.status503["POST /v1/cluster/join-tokens"] = 1
	before = f.calls["POST /v1/cluster/join-tokens"]
	if code := h.run("join-command"); code == exitOK || f.calls["POST /v1/cluster/join-tokens"] != before+1 {
		t.Fatalf("a join token create was retried: code %d, calls %d -> %d", code, before, f.calls["POST /v1/cluster/join-tokens"])
	}
}

func TestNodeMarkPost(t *testing.T) {
	for _, tc := range []struct {
		method, path string
		want         bool
	}{
		{http.MethodPost, "/v1/cluster/nodes/wkr-1/cordon", true},
		{http.MethodPost, "/v1/cluster/nodes/wkr-1/uncordon", true},
		{http.MethodPost, "/v1/cluster/nodes/wkr-1/drain", true},
		{http.MethodPost, "/v1/cluster/nodes/wkr-1/evacuate", true},
		{http.MethodPost, "/v1/cluster/join-tokens", false},
		{http.MethodPost, "/v1/cluster/wasm-migrate", false},
		{http.MethodPost, "/v1/cluster/nodes/wkr-1/storage-retired", false},
		{http.MethodGet, "/v1/cluster/nodes/wkr-1/cordon", false},
	} {
		if got := nodeMarkPost(tc.method, tc.path); got != tc.want {
			t.Errorf("nodeMarkPost(%s %s) = %v, want %v", tc.method, tc.path, got, tc.want)
		}
	}
}

// A drain that times out says how many sandboxes are left when it knows,
// and only that some are when its last read failed.
func TestDrainTimeoutMessage(t *testing.T) {
	if got := drainTimeout("wkr-1", time.Minute, 3, 0).Error(); !strings.Contains(got, "node wkr-1 still has 3 sandbox(es) after 1m0s") {
		t.Fatalf("known count = %q", got)
	}
	if got := drainTimeout("wkr-1", time.Minute, -1, 0).Error(); !strings.Contains(got, "node wkr-1 still has sandboxes after 1m0s") {
		t.Fatalf("unknown count = %q", got)
	}
	// Creates on their way are told apart from sandboxes.
	if got := drainTimeout("wkr-1", time.Minute, 0, 2).Error(); !strings.Contains(got, "node wkr-1 still has 0 sandbox(es) and 2 create(s) on their way to it after 1m0s") {
		t.Fatalf("with creates on their way = %q", got)
	}
}

func TestDrainEvacuate(t *testing.T) {
	h, f := standardFleet(t)
	f.owned["wkr-1"] = []string{"sb-r1", "sb-r2"}
	f.movable = map[string][]string{"wkr-1": {"sb-r1", "sb-r2"}}
	if code := h.run("drain", "wkr-1", "--evacuate", "--timeout", "1m"); code != exitOK {
		t.Fatalf("drain = %d %q", code, h.stderr.String())
	}
	for _, want := range []string{"moved sandbox sb-r1 off wkr-1", "moving sandbox sb-r2 failed (retrying)", "moved sandbox sb-r2 off wkr-1"} {
		if !strings.Contains(h.stderr.String(), want) {
			t.Fatalf("output lacks %q: %q", want, h.stderr.String())
		}
	}
	// Called until nothing movable is left, then never again.
	if f.evacuations != 2 {
		t.Fatalf("evacuate passes = %d, want 2", f.evacuations)
	}
	f.owned["wkr-1"] = []string{"sb-r3"}
	f.movable["wkr-1"] = []string{"sb-r3"}
	if code := h.run("drain", "wkr-1", "--evacuate", "--json"); code != exitOK {
		t.Fatalf("drain --json = %d %q", code, h.stderr.String())
	}
	var res struct {
		Evacuated []string `json:"evacuated"`
	}
	h.jsonOut(&res)
	if strings.Join(res.Evacuated, ",") != "sb-r3" {
		t.Fatalf("evacuated = %v", res.Evacuated)
	}
	// A refused pass (not cordoned, no leader) fails the drain.
	f.fail["POST /v1/cluster/nodes/wkr-1/evacuate"] = 1
	if code := h.run("drain", "wkr-1", "--evacuate"); code != exitError {
		t.Fatalf("refused pass = %d", code)
	}
}

// A sandbox the leader holds back for now (not moved: no worker can take
// it yet) is no failed try: drain says it stays, once, not "(retrying)",
// and keeps asking, so it moves on the pass after a worker can take it.
// Before, drain stopped asking once nothing counted as movable.
func TestDrainEvacuateRechecksAHeldBackSandbox(t *testing.T) {
	h, f := standardFleet(t)
	f.owned["wkr-1"] = []string{"sb-g"}
	f.held = map[string]map[string]int{"wkr-1": {"sb-g": 3}}
	if code := h.run("drain", "wkr-1", "--evacuate", "--timeout", "1m"); code != exitOK {
		t.Fatalf("drain = %d %q", code, h.stderr.String())
	}
	out := h.stderr.String()
	if n := strings.Count(out, "sandbox sb-g stays on wkr-1: no other worker can restore its memory"); n != 1 {
		t.Fatalf("the reason shown %d times, want once: %q", n, out)
	}
	if strings.Contains(out, "retrying") || !strings.Contains(out, "moved sandbox sb-g off wkr-1") {
		t.Fatalf("output %q", out)
	}
	if f.evacuations != 4 {
		t.Fatalf("evacuate passes = %d, want 4 (3 held back, then the move)", f.evacuations)
	}
}

// Sandboxes from before the cell's restore are counted by the leader, not
// listed: drain says so in one line, once while the count stays, and keeps
// asking, so a sandbox moves on the pass after its owner confirms it.
func TestDrainEvacuateSaysFrozenSandboxesOnce(t *testing.T) {
	h, f := standardFleet(t)
	f.owned["wkr-1"] = []string{"sb-f"}
	f.frozen = map[string]map[string]int{"wkr-1": {"sb-f": 3}}
	if code := h.run("drain", "wkr-1", "--evacuate", "--timeout", "10s"); code != exitOK {
		t.Fatalf("drain = %d %q", code, h.stderr.String())
	}
	out := h.stderr.String()
	if n := strings.Count(out, "1 sandbox(es) stay on wkr-1: from before the cell's restore"); n != 1 {
		t.Fatalf("the frozen line shown %d times, want once: %q", n, out)
	}
	if strings.Contains(out, "retrying") || strings.Contains(out, "sandbox sb-f stays") || !strings.Contains(out, "moved sandbox sb-f off wkr-1") {
		t.Fatalf("output %q", out)
	}
	if f.evacuations != 4 {
		t.Fatalf("evacuate passes = %d, want 4 (3 frozen, then the move)", f.evacuations)
	}
}

// A sandbox no worker can take is said once per change, not on every
// pass: once when it is first held back, and again only after a pass
// where its move was tried and failed. A move that was tried and failed
// is said each time, as "failed (retrying)".
func TestDrainEvacuateSaysNoTargetOncePerChange(t *testing.T) {
	h, f := standardFleet(t)
	f.owned["wkr-1"] = []string{"sb-r"}
	const noTarget = "not moved: no worker can take it now"
	f.script = map[string][]string{"wkr-1": {noTarget, noTarget, noTarget, "release on wkr-1: busy", noTarget, noTarget, ""}}
	if code := h.run("drain", "wkr-1", "--evacuate", "--timeout", "1m"); code != exitOK {
		t.Fatalf("drain = %d %q", code, h.stderr.String())
	}
	out := h.stderr.String()
	if n := strings.Count(out, "sandbox sb-r stays on wkr-1: no worker can take it now"); n != 2 {
		t.Fatalf("no target said %d times, want 2 (before and after the failed try): %q", n, out)
	}
	if n := strings.Count(out, "moving sandbox sb-r failed (retrying): release on wkr-1: busy"); n != 1 {
		t.Fatalf("the failed try said %d times, want 1: %q", n, out)
	}
	if !strings.Contains(out, "moved sandbox sb-r off wkr-1") || f.evacuations != 7 {
		t.Fatalf("passes %d, output %q", f.evacuations, out)
	}
}
