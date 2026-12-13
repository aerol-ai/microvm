package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/nodeupgrade"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

type fakeGuardAPI struct {
	members []cluster.Member
	// voters is raft_voters; nil sends the voters the members' flags name,
	// as a daemon with the field does.
	voters []string
	// legacy leaves raft_voters out, as a daemon from before the field.
	legacy      bool
	membersErr  error
	transfer    upgradewire.LeaderTransferResponse
	transferErr error
	transfers   int
	// after are the member lists the later reads return, one per read, the
	// last repeating; empty means every read returns members. reads counts
	// the reads.
	after [][]cluster.Member
	reads int
	// active is active_fsm_ops_version; 0 leaves it out.
	active int
}

// fastSettle shortens the guard's re-read window, so a refusal takes
// milliseconds rather than stopGuardSettle.
func fastSettle(t *testing.T) {
	t.Helper()
	settle, poll := stopGuardSettle, stopGuardSettlePoll
	stopGuardSettle, stopGuardSettlePoll = 30*time.Millisecond, time.Millisecond
	t.Cleanup(func() { stopGuardSettle, stopGuardSettlePoll = settle, poll })
}

func (f *fakeGuardAPI) ClusterMode(context.Context) (bool, error) { return true, nil }

func (f *fakeGuardAPI) Members(context.Context) (memberList, error) {
	f.reads++
	members := f.members
	if n := f.reads - 2; n >= 0 && len(f.after) > 0 {
		members = f.after[min(n, len(f.after)-1)]
	}
	if f.membersErr != nil || f.legacy {
		return memberList{Members: members}, f.membersErr
	}
	voters := f.voters
	if voters == nil {
		voters = []string{}
		for _, m := range members {
			if m.Voter {
				voters = append(voters, m.NodeID)
			}
		}
	}
	return memberList{Members: members, RaftVoters: voters, ActiveFSMOpsVersion: f.active}, nil
}

func (f *fakeGuardAPI) TransferLeadership(context.Context) (upgradewire.LeaderTransferResponse, error) {
	f.transfers++
	return f.transfer, f.transferErr
}

func srv(id string, alive, leader bool) cluster.Member {
	return cluster.Member{NodeID: id, Alive: alive, Voter: true, Leader: leader}
}

func TestGuardServerStop(t *testing.T) {
	fastSettle(t)
	worker := cluster.Member{NodeID: "w1", Alive: true}
	cases := []struct {
		name          string
		self          string
		api           fakeGuardAPI
		allow         bool
		wantErr       string
		wantTransfers int
		wantOut       string
		// wantReads, when set, is how many member lists the guard read;
		// wantMoreReads says it re-read at least once.
		wantReads     int
		wantMoreReads bool
	}{
		// A server the rollout just restarted is back on /health before
		// this node's gossip lists it alive: the guard re-reads and goes on.
		{name: "a server that just restarted shows up on a re-read: goes on", self: "s2",
			api: fakeGuardAPI{members: []cluster.Member{srv("s1", true, true), srv("s2", true, false), srv("s3", false, false)},
				after: [][]cluster.Member{{srv("s1", true, true), srv("s2", true, false), srv("s3", true, false)}}},
			wantOut: "waiting up to", wantReads: 2},
		{name: "a server still down after the window: refuses", self: "s2",
			api:     fakeGuardAPI{members: []cluster.Member{srv("s1", true, true), srv("s2", true, false), srv("s3", false, false)}},
			wantErr: "these servers are down: s3", wantOut: "to show s3 alive", wantMoreReads: true},
		{name: "--allow-downtime does not wait", self: "s2", allow: true,
			api:       fakeGuardAPI{members: []cluster.Member{srv("s1", true, true), srv("s2", true, false), srv("s3", false, false)}},
			wantReads: 1, wantOut: "going on because --allow-downtime"},
		{name: "a down voter that leaves a majority is not waited for", self: "s3",
			api:       fakeGuardAPI{members: []cluster.Member{srv("s1", true, true), srv("s2", true, false), srv("s3", true, false), srv("s4", true, false), srv("s5", false, false)}},
			wantReads: 1},
		{name: "two voters, both up: nothing a re-read can change", self: "s2",
			api:       fakeGuardAPI{members: []cluster.Member{srv("s1", true, true), srv("s2", true, false)}},
			wantErr:   "leaves 1 of 2 voting servers up",
			wantReads: 1},
		{name: "three servers up, follower: goes on", self: "s2",
			api: fakeGuardAPI{members: []cluster.Member{srv("s1", true, true), srv("s2", true, false), srv("s3", true, false), worker}}},
		{name: "a worker never checks quorum", self: "w1",
			api: fakeGuardAPI{members: []cluster.Member{srv("s1", true, true), srv("s2", false, false), srv("s3", false, false), worker}}},
		{name: "one of three down: stopping a second loses quorum", self: "s2",
			api:     fakeGuardAPI{members: []cluster.Member{srv("s1", true, true), srv("s2", true, false), srv("s3", false, false)}},
			wantErr: "leaves 1 of 3 voting servers up, and Raft needs 2; these servers are down: s3"},
		{name: "one of three down with --allow-downtime: warns and goes on", self: "s2", allow: true,
			api:     fakeGuardAPI{members: []cluster.Member{srv("s1", true, true), srv("s2", true, false), srv("s3", false, false)}},
			wantOut: "going on because --allow-downtime"},
		{name: "one voter only warns (install.sh re-run on a one-server cluster)", self: "s1",
			api:     fakeGuardAPI{members: []cluster.Member{srv("s1", true, true), worker}},
			wantOut: "s1 is the only voting server"},
		{name: "two voters, one down: refuses", self: "s1",
			api:     fakeGuardAPI{members: []cluster.Member{srv("s1", true, true), srv("s2", false, false)}},
			wantErr: "leaves 0 of 2 voting servers up"},
		{name: "one voter with --allow-downtime: no hand-off to try", self: "s1", allow: true,
			api: fakeGuardAPI{members: []cluster.Member{srv("s1", true, true)}}},
		{name: "the leader hands off first", self: "s1",
			api:           fakeGuardAPI{members: []cluster.Member{srv("s1", true, true), srv("s2", true, false), srv("s3", true, false)}, transfer: upgradewire.LeaderTransferResponse{Leader: "s3", Term: 7}},
			wantTransfers: 1, wantOut: "handed leadership to s3 (term 7)"},
		{name: "a failed hand-off refuses", self: "s1",
			api:           fakeGuardAPI{members: []cluster.Member{srv("s1", true, true), srv("s2", true, false), srv("s3", true, false)}, transferErr: errors.New("boom")},
			wantTransfers: 1, wantErr: "handing leadership to another server failed"},
		{name: "a failed hand-off with --allow-downtime warns", self: "s1", allow: true,
			api:           fakeGuardAPI{members: []cluster.Member{srv("s1", true, true), srv("s2", true, false), srv("s3", true, false)}, transferErr: errors.New("boom")},
			wantTransfers: 1, wantOut: "could not hand off leadership"},
		{name: "still leading after the hand-off refuses", self: "s1",
			api:           fakeGuardAPI{members: []cluster.Member{srv("s1", true, true), srv("s2", true, false), srv("s3", true, false)}, transfer: upgradewire.LeaderTransferResponse{Leader: "s1"}},
			wantTransfers: 1, wantErr: "still leads after the hand-off"},
		{name: "still leading with --allow-downtime goes on", self: "s1", allow: true,
			api:           fakeGuardAPI{members: []cluster.Member{srv("s1", true, true), srv("s2", true, false), srv("s3", true, false)}, transfer: upgradewire.LeaderTransferResponse{Leader: "s1"}},
			wantTransfers: 1},
		{name: "members unreadable refuses", self: "s1",
			api:     fakeGuardAPI{membersErr: errors.New("connection refused")},
			wantErr: "quorum cannot be checked"},
		{name: "members unreadable with --allow-downtime warns", self: "s1", allow: true,
			api:     fakeGuardAPI{membersErr: errors.New("connection refused")},
			wantOut: "could not check quorum"},
		{name: "this node not listed refuses", self: "s9",
			api:     fakeGuardAPI{members: []cluster.Member{srv("s1", true, true)}},
			wantErr: `node "s9" is not in the local member list`},
		{name: "this node not listed with --allow-downtime goes on", self: "s9", allow: true,
			api: fakeGuardAPI{members: []cluster.Member{srv("s1", true, true)}}},
		// J2: gossip forgot two dead voters of five. The member list shows
		// 3 of 3 up; the Raft configuration still has 5, so stopping one
		// leaves 2 of 5 and is refused.
		{name: "voters gossip forgot still count", self: "s2",
			api: fakeGuardAPI{members: []cluster.Member{srv("s1", true, true), srv("s2", true, false), srv("s3", true, false), worker},
				voters: []string{"s1", "s2", "s3", "s4", "s5"}},
			wantErr: "leaves 2 of 5 voting servers up, and Raft needs 3; these servers are down: s4, s5"},
		{name: "voters gossip forgot, with --allow-downtime: warns", self: "s2", allow: true,
			api: fakeGuardAPI{members: []cluster.Member{srv("s1", true, true), srv("s2", true, false), srv("s3", true, false)},
				voters: []string{"s1", "s2", "s3", "s4", "s5"}},
			wantOut: "leaves 2 of 5 voting servers up"},
		{name: "five voters, one forgotten: a stop keeps quorum", self: "s3",
			api: fakeGuardAPI{members: []cluster.Member{srv("s1", true, true), srv("s2", true, false), srv("s3", true, false), srv("s4", true, false)},
				voters: []string{"s1", "s2", "s3", "s4", "s5"}}},
		{name: "the Raft configuration decides who votes, not a stale flag", self: "s2",
			api: fakeGuardAPI{members: []cluster.Member{srv("s1", true, true), {NodeID: "s2", Alive: true}, srv("s3", false, false)},
				voters: []string{"s1", "s2", "s3"}},
			wantErr: "leaves 1 of 3 voting servers up"},
		{name: "a node the Raft configuration does not list as a voter goes on", self: "s3",
			api: fakeGuardAPI{members: []cluster.Member{srv("s1", true, true), srv("s2", false, false), srv("s3", true, false)},
				voters: []string{"s1", "s2"}}},
		{name: "this node missing from gossip but voting still counts", self: "s2",
			api:     fakeGuardAPI{members: []cluster.Member{srv("s1", true, true)}, voters: []string{"s1", "s2", "s3"}},
			wantErr: "leaves 1 of 3 voting servers up, and Raft needs 2; these servers are down: s3"},
		{name: "an older daemon without raft_voters: gossip count with a warning", self: "s2",
			api:     fakeGuardAPI{legacy: true, members: []cluster.Member{srv("s1", true, true), srv("s2", true, false), srv("s3", true, false)}},
			wantOut: "does not list the Raft voters"},
		{name: "an older daemon without raft_voters still refuses what it can see", self: "s2",
			api:     fakeGuardAPI{legacy: true, members: []cluster.Member{srv("s1", true, true), srv("s2", true, false), srv("s3", false, false)}},
			wantErr: "leaves 1 of 3 voting servers up"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			api := tc.api
			err := guardServerStop(context.Background(), stopGuardEnv{cluster: true, nodeID: tc.self}, &api, tc.allow, &out)
			if tc.wantErr == "" && err != nil {
				t.Fatalf("err = %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			if api.transfers != tc.wantTransfers {
				t.Fatalf("transfers = %d, want %d", api.transfers, tc.wantTransfers)
			}
			if tc.wantOut != "" && !strings.Contains(out.String(), tc.wantOut) {
				t.Fatalf("out = %q, want %q", out.String(), tc.wantOut)
			}
			if tc.wantReads > 0 && api.reads != tc.wantReads {
				t.Fatalf("reads = %d, want %d", api.reads, tc.wantReads)
			}
			if tc.wantMoreReads && api.reads < 2 {
				t.Fatalf("reads = %d, want a re-read", api.reads)
			}
		})
	}
}

// A guard whose caller gave up while it waits refuses at once with what
// it last read: it never stops sandboxd for want of an answer.
func TestGuardServerStopCancelledWhileSettling(t *testing.T) {
	settle, poll := stopGuardSettle, stopGuardSettlePoll
	stopGuardSettle, stopGuardSettlePoll = time.Minute, time.Second
	t.Cleanup(func() { stopGuardSettle, stopGuardSettlePoll = settle, poll })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	api := fakeGuardAPI{members: []cluster.Member{srv("s1", true, true), srv("s2", true, false), srv("s3", false, false)}}
	start := time.Now()
	err := guardServerStop(ctx, stopGuardEnv{cluster: true, nodeID: "s2"}, &api, false, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "these servers are down: s3") {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 5*time.Second || api.reads != 1 {
		t.Fatalf("waited %s with %d reads after the caller gave up", time.Since(start), api.reads)
	}
}

// An older daemon without raft_voters: the re-read counts voters from the
// members' flags, as the guard does.
func TestDownVotersBlockingFromVoterFlags(t *testing.T) {
	list := memberList{Members: []cluster.Member{srv("s1", true, true), srv("s2", true, false), srv("s3", false, false)}}
	if got := downVotersBlocking(list, "s2"); len(got) != 1 || got[0] != "s3" {
		t.Fatalf("down = %v", got)
	}
	if got := downVotersBlocking(list, "w1"); got != nil {
		t.Fatalf("a node that does not vote = %v", got)
	}
}

func TestReadStopGuardEnv(t *testing.T) {
	dir := t.TempDir()
	envFile := filepath.Join(dir, "sandboxd.env")
	os.WriteFile(envFile, []byte("SB_PAT_TOKEN=pat-1\nSB_API_PORT=9999\nSB_API_HOST=0.0.0.0\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "cluster.env"), []byte("SB_ENABLE_CLUSTER=true\nSB_NODE_ID=s2\nSB_API_HOST=10.0.0.5\n"), 0o600)
	e := readStopGuardEnv(envFile)
	// SB_API_HOST=10.0.0.5: the admin token stays on loopback (round 3).
	if !e.cluster || e.nodeID != "s2" || e.pat != "pat-1" || e.apiURL != "http://127.0.0.1:9999" {
		t.Fatalf("env = %+v", e)
	}
	// local.env (the sandboxd.service.d/local.conf drop-in) loads last and
	// wins over both.
	os.WriteFile(filepath.Join(dir, "local.env"), []byte("SB_PAT_TOKEN=pat-local\nSB_NODE_ID=s3\n"), 0o600)
	if e = readStopGuardEnv(envFile); e.nodeID != "s3" || e.pat != "pat-local" || !e.cluster {
		t.Fatalf("with local.env: %+v", e)
	}
	// The admin token's own listener, when the node has one: its API port
	// refuses the admin token (round-2 review, item 1). Only under host
	// scope, where a node can have one at all.
	for _, tc := range []struct{ env, want string }{
		{"SB_PAT_SCOPE=host\nSB_PAT_LOCAL_LISTEN=127.0.0.1:21219\nSB_API_PORT=21212\n", "http://127.0.0.1:21219"},
		{"SB_PAT_SCOPE=HOST\nSB_PAT_LOCAL_LISTEN=[::1]:21219\n", "http://[::1]:21219"},
		{"SB_PAT_SCOPE=any\nSB_PAT_LOCAL_LISTEN=127.0.0.1:21219\n", "http://127.0.0.1:21212"},
		{"SB_PAT_SCOPE=host\nSB_API_HOST=::\nSB_API_PORT=9000\n", "http://127.0.0.1:9000"},
	} {
		d := t.TempDir()
		os.WriteFile(filepath.Join(d, "sandboxd.env"), []byte(tc.env), 0o600)
		if got := readStopGuardEnv(filepath.Join(d, "sandboxd.env")).apiURL; got != tc.want {
			t.Errorf("%q: apiURL %s, want %s", tc.env, got, tc.want)
		}
	}
	// No files: off cluster mode, default local API.
	e = readStopGuardEnv(filepath.Join(t.TempDir(), "sandboxd.env"))
	if e.cluster || e.apiURL != "http://127.0.0.1:21212" {
		t.Fatalf("defaults = %+v", e)
	}
	// The hook is a no-op off cluster mode: it never builds a client.
	old := newStopGuardAPI
	newStopGuardAPI = func(stopGuardEnv) stopGuardAPI { t.Fatal("client built off cluster mode"); return nil }
	defer func() { newStopGuardAPI = old }()
	if err := serverStopGuard(nodeupgrade.Paths{EnvFile: filepath.Join(t.TempDir(), "sandboxd.env")}, &bytes.Buffer{})(context.Background(), false); err != nil {
		t.Fatal(err)
	}
}

// The hook on a cluster node uses the local API client, which sends the
// node's PAT and reads the members and hand-off routes.
func TestServerStopGuardAgainstTheLocalAPI(t *testing.T) {
	fastSettle(t)
	var gotAuth []string
	voters := []string{"s1", "s2", "s3"}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = append(gotAuth, r.Header.Get("Authorization"))
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/health":
			json.NewEncoder(w).Encode(map[string]any{"version": "v1", "cluster_topology": "mixed"})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/cluster/members":
			json.NewEncoder(w).Encode(map[string]any{"members": []cluster.Member{srv("s1", true, true), srv("s2", true, false), srv("s3", true, false)},
				"raft_voters": voters})
		case r.Method == http.MethodPost && r.URL.Path == upgradewire.ClusterLeaderTransferPath:
			var req upgradewire.LeaderTransferRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || r.Header.Get("Content-Type") != "application/json" {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			json.NewEncoder(w).Encode(upgradewire.LeaderTransferResponse{Leader: "s2", Term: 3})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	old := newStopGuardAPI
	newStopGuardAPI = func(e stopGuardEnv) stopGuardAPI {
		return &localAPI{base: ts.URL, pat: e.pat, http: ts.Client()}
	}
	defer func() { newStopGuardAPI = old }()
	dir := t.TempDir()
	envFile := filepath.Join(dir, "sandboxd.env")
	os.WriteFile(envFile, []byte("SB_PAT_TOKEN=pat-9\nSB_ENABLE_CLUSTER=true\nSB_NODE_ID=s1\n"), 0o600)
	var out bytes.Buffer
	if err := serverStopGuard(nodeupgrade.Paths{EnvFile: envFile}, &out)(context.Background(), false); err != nil {
		t.Fatalf("guard: %v", err)
	}
	if !strings.Contains(out.String(), "handed leadership to s2") || len(gotAuth) != 3 || gotAuth[0] != "Bearer pat-9" {
		t.Fatalf("out=%q auth=%v", out.String(), gotAuth)
	}
	// Two voters gossip no longer lists: the daemon's raft_voters still
	// names them, and the guard refuses (J2).
	voters = []string{"s1", "s2", "s3", "s4", "s5"}
	out.Reset()
	err := serverStopGuard(nodeupgrade.Paths{EnvFile: envFile}, &out)(context.Background(), false)
	if err == nil || !strings.Contains(err.Error(), "leaves 2 of 5 voting servers up") {
		t.Fatalf("guard with forgotten voters = %v", err)
	}

	// Error answers surface with their status; an empty member list is
	// an error, not "no voters".
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/cluster/members" {
			w.Write([]byte(`{}`))
			return
		}
		http.Error(w, "nope", http.StatusConflict)
	}))
	defer bad.Close()
	a := &localAPI{base: bad.URL, http: bad.Client()}
	if _, err := a.Members(context.Background()); err == nil || !strings.Contains(err.Error(), "listed no members") {
		t.Fatalf("empty members err = %v", err)
	}
	if _, err := a.TransferLeadership(context.Background()); err == nil || !strings.Contains(err.Error(), "409") {
		t.Fatalf("transfer err = %v", err)
	}
	garbage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("not json")) }))
	defer garbage.Close()
	if _, err := (&localAPI{base: garbage.URL, http: garbage.Client()}).Members(context.Background()); err == nil {
		t.Fatal("garbage members decoded")
	}
	if _, err := (&localAPI{base: "http://127.0.0.1:1", http: &http.Client{}}).Members(context.Background()); err == nil {
		t.Fatal("closed port answered")
	}
	if _, err := (&localAPI{base: "http://bad\x7f", http: &http.Client{}}).Members(context.Background()); err == nil {
		t.Fatal("bad url accepted")
	}
	if err := (&localAPI{base: ts.URL, http: ts.Client()}).do(context.Background(), http.MethodPost, "/x", make(chan int), nil); err == nil {
		t.Fatal("unmarshalable body accepted")
	}
}

// The env files say cluster mode, but the running daemon says it is a single
// node (a systemd drop-in turned cluster mode off after cluster.env, as the
// single-node upgrade test does): the guard asks /health and steps aside. If
// /health can't be read, it keeps the safe answer and checks quorum.
func TestServerStopGuardTrustsTheRunningDaemonsMode(t *testing.T) {
	var paths []string
	health := map[string]any{"version": "v1"}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		switch r.URL.Path {
		case "/health":
			if health == nil {
				http.Error(w, "down", http.StatusServiceUnavailable)
				return
			}
			json.NewEncoder(w).Encode(health)
		default:
			http.Error(w, "no members", http.StatusServiceUnavailable)
		}
	}))
	defer ts.Close()
	old := newStopGuardAPI
	newStopGuardAPI = func(e stopGuardEnv) stopGuardAPI { return &localAPI{base: ts.URL, pat: e.pat, http: ts.Client()} }
	defer func() { newStopGuardAPI = old }()
	dir := t.TempDir()
	envFile := filepath.Join(dir, "sandboxd.env")
	os.WriteFile(envFile, []byte("SB_PAT_TOKEN=p\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "cluster.env"), []byte("SB_ENABLE_CLUSTER=true\nSB_NODE_ID=node1\n"), 0o600)
	guard := serverStopGuard(nodeupgrade.Paths{EnvFile: envFile}, &bytes.Buffer{})

	if err := guard(context.Background(), false); err != nil {
		t.Fatalf("single node by /health: %v", err)
	}
	if len(paths) != 1 || paths[0] != "/health" {
		t.Fatalf("calls = %v, want only /health", paths)
	}
	// /health down, or with no version: the guard checks quorum and,
	// unable to read members, refuses.
	for _, h := range []map[string]any{nil, {}} {
		health, paths = h, nil
		if err := guard(context.Background(), false); err == nil || !strings.Contains(err.Error(), "quorum cannot be checked") {
			t.Fatalf("health %v: err = %v", h, err)
		}
	}
	// A daemon that reports a cluster by node count is a cluster too.
	health, paths = map[string]any{"version": "v1", "cluster_nodes": 3}, nil
	if err := guard(context.Background(), false); err == nil {
		t.Fatal("cluster_nodes > 0 was treated as a single node")
	}
}

// A server never takes a sandboxd below the cluster's active version: it
// would replay entries it cannot apply (issue #1795). One at or above it,
// and any build when the version is unknown, go on.
func TestRefuseBelowActiveVersion(t *testing.T) {
	for _, tc := range []struct {
		name       string
		active, fv int
		want       string
	}{
		{name: "below the active version", active: 28, fv: 27, want: "applies FSM ops version 27, and the cluster's active version is 28"},
		{name: "a build too old to say", active: 28, fv: 0, want: "does not say its FSM ops version"},
		{name: "at the active version", active: 28, fv: 28},
		{name: "above it", active: 28, fv: 29},
		{name: "no active version known", active: 0, fv: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := refuseBelowActiveVersion("s2", tc.active, tc.fv)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("err = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "server s2") ||
				!strings.Contains(err.Error(), "fsm ops version 28 or more") {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// The hook asks the local sandboxd for the active version, as the quorum
// guard does: off cluster mode it asks nothing, on a node with no Raft
// state (no version in the answer) it lets any build in, and when the
// daemon cannot be asked it warns and leaves the refusal to the quorum
// guard.
func TestActiveVersionGuard(t *testing.T) {
	dir := t.TempDir()
	envFile := filepath.Join(dir, "sandboxd.env")
	os.WriteFile(envFile, []byte("SB_PAT_TOKEN=p\nSB_ENABLE_CLUSTER=true\nSB_NODE_ID=s2\n"), 0o600)
	old := newStopGuardAPI
	t.Cleanup(func() { newStopGuardAPI = old })
	for _, tc := range []struct {
		name    string
		api     fakeGuardAPI
		fv      int
		wantErr string
		wantOut string
	}{
		{name: "a server below the active version refuses", api: fakeGuardAPI{members: []cluster.Member{srv("s2", true, false)}, active: 28}, fv: 27,
			wantErr: "refusing to install this sandboxd on server s2"},
		{name: "a server at the active version goes on", api: fakeGuardAPI{members: []cluster.Member{srv("s2", true, false)}, active: 28}, fv: 28},
		{name: "a node with no Raft state goes on", api: fakeGuardAPI{members: []cluster.Member{{NodeID: "s2", Alive: true}}}, fv: 3},
		{name: "a daemon that cannot be asked warns and goes on", api: fakeGuardAPI{membersErr: errors.New("connection refused")}, fv: 3,
			wantOut: "could not read the active cluster version"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := tc.api
			newStopGuardAPI = func(stopGuardEnv) stopGuardAPI { return &api }
			var out bytes.Buffer
			err := activeVersionGuard(nodeupgrade.Paths{EnvFile: envFile}, &out)(context.Background(), tc.fv)
			if tc.wantErr == "" && err != nil {
				t.Fatalf("err = %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			if tc.wantOut != "" && !strings.Contains(out.String(), tc.wantOut) {
				t.Fatalf("out = %q, want %q", out.String(), tc.wantOut)
			}
		})
	}
	// Off cluster mode the hook builds no client.
	newStopGuardAPI = func(stopGuardEnv) stopGuardAPI { t.Fatal("client built off cluster mode"); return nil }
	if err := activeVersionGuard(nodeupgrade.Paths{EnvFile: filepath.Join(t.TempDir(), "sandboxd.env")}, &bytes.Buffer{})(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
}

// Against the local API: the version comes from the members answer's
// active_fsm_ops_version, and a daemon whose /health says single node is
// asked nothing more.
func TestActiveVersionGuardAgainstTheLocalAPI(t *testing.T) {
	health := map[string]any{"version": "v1", "cluster_topology": "mixed"}
	active := 28
	var paths []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		switch r.URL.Path {
		case "/health":
			json.NewEncoder(w).Encode(health)
		case "/v1/cluster/members":
			body := map[string]any{"members": []cluster.Member{srv("s1", true, true)}, "raft_voters": []string{"s1"}}
			if active > 0 {
				body["active_fsm_ops_version"] = active
			}
			json.NewEncoder(w).Encode(body)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	old := newStopGuardAPI
	newStopGuardAPI = func(e stopGuardEnv) stopGuardAPI { return &localAPI{base: ts.URL, pat: e.pat, http: ts.Client()} }
	defer func() { newStopGuardAPI = old }()
	dir := t.TempDir()
	envFile := filepath.Join(dir, "sandboxd.env")
	os.WriteFile(envFile, []byte("SB_PAT_TOKEN=p\nSB_ENABLE_CLUSTER=true\nSB_NODE_ID=s1\n"), 0o600)
	guard := activeVersionGuard(nodeupgrade.Paths{EnvFile: envFile}, &bytes.Buffer{})
	if err := guard(context.Background(), 27); err == nil || !strings.Contains(err.Error(), "active version is 28") {
		t.Fatalf("below the active version: %v", err)
	}
	if err := guard(context.Background(), 28); err != nil {
		t.Fatalf("at the active version: %v", err)
	}
	// A daemon from before the field sends none: nothing to check.
	active = 0
	if err := guard(context.Background(), 3); err != nil {
		t.Fatalf("no version in the answer: %v", err)
	}
	health, active, paths = map[string]any{"version": "v1"}, 28, nil
	if err := guard(context.Background(), 3); err != nil || len(paths) != 1 || paths[0] != "/health" {
		t.Fatalf("single node by /health: %v, calls %v", err, paths)
	}
}
