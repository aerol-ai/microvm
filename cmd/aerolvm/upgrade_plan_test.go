package main

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/release"
)

func planHarness(t *testing.T, cluster bool, running string) (*harness, *fakeUpgrade, *fakeReleases) {
	r := newFakeReleases(t)
	publishStd(r)
	f := newFakeUpgrade(t, cluster, running)
	h := upgradeHarness(t, f)
	h.env["AEROLVM_RELEASE_URL"] = r.base()
	return h, f, r
}

func TestUpgradePlanCluster(t *testing.T) {
	h, f, _ := planHarness(t, true, "v0.6.12")
	stdFleet(f, "v0.6.12")
	// Two pages: two WASM and one isolate sandbox among others.
	f.sandboxPages = [][]map[string]any{
		{{"id": "sb-1", "runtime": "wasm"}, {"id": "sb-2", "runtime": "docker"}},
		{{"id": "sb-3", "runtime": "isolate"}, {"id": "sb-4", "runtime": "wasm"}, {"id": "sb-5", "runtime": "firecracker"}},
	}
	// wkr-2 is down; wkr-3 already runs the target; the leader is srv-a.
	f.members[5]["alive"] = false
	f.members[6]["version"] = "v0.6.13"
	f.members = append(f.members, map[string]any{"node_id": "wkr-4", "role": "worker", "alive": true, "version": "v0.6.12"},
		map[string]any{"node_id": "wkr-5", "role": "worker", "alive": true, "version": "v0.6.12"})
	for _, tc := range []struct {
		args   []string
		golden string
	}{
		{[]string{"upgrade", "plan", "v0.6.13", "--batch", "2", "--pause-after", "1"}, "plan-cluster.golden"},
		{[]string{"upgrade", "plan", "v0.6.13", "-o", "json"}, "plan-cluster-json.golden"},
		{[]string{"upgrade", "plan", "v0.6.13", "--output", "yaml", "--arch", "amd64"}, "plan-cluster-yaml.golden"},
	} {
		code := h.run(tc.args...)
		if code != exitOK {
			t.Fatalf("%v = %d %s", tc.args, code, h.stderr.String())
		}
		checkGoldenIn(t, "upgrade", tc.golden, h.cleanTranscript(code, h.env["AEROLVM_RELEASE_URL"], "<releases>"))
	}
	var p upgradePlan
	if code := h.run("upgrade", "plan", "v0.6.13", "--json"); code != exitOK {
		t.Fatal(h.stderr.String())
	}
	h.jsonOut(&p)
	// The leader goes last of the servers; workers in batches of 10%, at
	// least 1. A node the leader skips or has nothing to do for keeps its
	// place, as in `upgrade status`.
	order := map[string]int{}
	for _, n := range p.Nodes {
		order[n.NodeID] = n.Order
	}
	if order["srv-a"] != 3 || order["srv-b"] != 1 || order["ing-1"] != 4 || order["wkr-2"] != 6 || order["wkr-3"] != 7 || p.BatchSize != 1 ||
		p.HostSetup != "changes" || p.EgressGateway != "stays up" || p.RollbackAfterFinalize || p.OneWayMigrations[0] != 7 || !p.Allowed {
		t.Fatalf("plan = %+v", p)
	}
}

// plan reads raft_servers and raft_voters from the members list: a mixed
// Raft server that does not vote goes with the servers, a mixed node
// outside Raft with the workers, and a voter gossip has dropped is listed,
// down. With no raft_servers (an older server), plan guesses as before and
// says so.
func TestUpgradePlanReadsTheRaftServers(t *testing.T) {
	h, f, _ := planHarness(t, true, "v0.6.12")
	stdFleet(f, "v0.6.12")
	f.members = append(f.members, map[string]any{"node_id": "mix-6", "role": "mixed", "alive": true, "version": "v0.6.12"},
		map[string]any{"node_id": "mix-11", "role": "mixed", "alive": true, "version": "v0.6.12"})
	f.raftVoters = []string{"srv-a", "srv-b", "srv-c", "srv-d", "srv-e"}
	f.raftServers = append(slices.Clone(f.raftVoters), "mix-6")
	tiers := func() map[string]string {
		t.Helper()
		var p upgradePlan
		if code := h.run("upgrade", "plan", "v0.6.13", "-o", "json"); code != exitOK {
			t.Fatal(h.stderr.String())
		}
		h.jsonOut(&p)
		out := map[string]string{}
		for _, n := range p.Nodes {
			out[n.NodeID] = n.Tier + "/" + n.Action
		}
		out["warnings"] = strings.Join(p.Warnings, "\n")
		return out
	}
	got := tiers()
	if got["mix-6"] != "servers/upgrade" || got["mix-11"] != "workers/upgrade" || got["srv-d"] != "servers/"+actionDown || got["srv-e"] != "servers/"+actionDown ||
		strings.Contains(got["warnings"], "does not say which nodes are Raft servers") {
		t.Fatalf("with the lists: %v", got)
	}
	f.noRaftServers = true
	got = tiers()
	if got["mix-6"] != "servers/upgrade" || got["mix-11"] != "servers/upgrade" ||
		!strings.Contains(got["warnings"], "this sandboxd does not say which nodes are Raft servers, so plan puts mix-11, mix-6 with the servers") {
		t.Fatalf("with no raft_servers: %v", got)
	}
}

func TestUpgradePlanSingleNodeAndRefusals(t *testing.T) {
	h, f, r := planHarness(t, false, "v0.6.12")
	f.sandboxPages = [][]map[string]any{{{"id": "sb-1", "runtime": "docker"}}}
	code := h.run("upgrade", "plan", "v0.6.13")
	if code != exitOK {
		t.Fatal(h.stderr.String())
	}
	checkGoldenIn(t, "upgrade", "plan-single.golden", h.cleanTranscript(code, h.env["AEROLVM_RELEASE_URL"], "<releases>"))

	// A node three releases back: refused, with the releases to step
	// through (v0.6.11 has no release.json, so the walk stops there).
	r.publish("v0.6.14", releaseFiles("v0.6.14", releaseMeta("v0.6.14", "v0.6.13", "install-13", []int{2}), "amd64"), true)
	h2, _, _ := planHarness(t, false, "v0.6.10")
	h2.env["AEROLVM_RELEASE_URL"] = r.base()
	code = h2.run("upgrade", "plan", "v0.6.14")
	if code != exitError {
		t.Fatalf("skew = %d", code)
	}
	checkGoldenIn(t, "upgrade", "plan-skew.golden", h2.cleanTranscript(code, r.base(), "<releases>"))

	// A downgrade is a rollback, not an apply.
	h3, _, _ := planHarness(t, false, "v0.6.13")
	if code := h3.run("upgrade", "plan", "v0.6.12"); code != exitError || !strings.Contains(h3.stdout.String(), "going back is: aerolvm upgrade rollback") {
		t.Fatalf("downgrade = %d %q", code, h3.stdout.String())
	}
	// Already on the target: nothing to do.
	if code := h3.run("upgrade", "plan", "v0.6.13"); code != exitOK || !strings.Contains(h3.stdout.String(), "skip: already on the target") ||
		!strings.Contains(h3.stdout.String(), "nothing to do") {
		t.Fatalf("on target = %d %q", code, h3.stdout.String())
	}
}

func TestUpgradePlanNeedsNetworkAndUnversioned(t *testing.T) {
	h, f, r := planHarness(t, true, "v0.6.12")
	f.members = []map[string]any{{"node_id": "only", "role": "server", "alive": true, "version": "v0.6.12", "voter": true, "leader": true}}
	m := releaseMeta("v0.6.13", "v0.6.12", "install-13", []int{1})
	m.HostSetupNeedsNetwork = true
	r.publish("v0.6.13", releaseFiles("v0.6.13", m, "amd64"), true)
	out := filepath.Join(t.TempDir(), "b.tgz")
	if code := h.run("release", "pull", "v0.6.13", "-o", out); code != exitOK {
		t.Fatal(h.stderr.String())
	}
	// From the release URL it is fine; from a bundle it is refused.
	if code := h.run("upgrade", "plan", "v0.6.13"); code != exitOK || !strings.Contains(h.stdout.String(), "needs packages or network access") ||
		!strings.Contains(h.stdout.String(), "one Raft server") {
		t.Fatalf("online = %d %q", code, h.stdout.String())
	}
	if code := h.run("upgrade", "plan", "v0.6.13", "--from", out); code != exitError || !strings.Contains(h.stdout.String(), "can't be applied from --from or a bundle") {
		t.Fatalf("bundle = %d %q", code, h.stdout.String())
	}
	if code := h.run("upgrade", "apply", "v0.6.13", "--from", out); code != exitError || !strings.Contains(h.stderr.String(), "host_setup") && !strings.Contains(h.stderr.String(), "can't be applied from --from") {
		t.Fatalf("apply bundle = %d %q", code, h.stderr.String())
	}
	if f.sawCall("POST /v1/cluster/upgrade") != 0 {
		t.Fatal("apply sent a refused bundle")
	}
	// A dev build: no release.json, versions can't be ordered.
	dir, _ := distDir(t, "itest-abc-b", false)
	f.members[0]["version"] = "itest-abc"
	if code := h.run("upgrade", "plan", "itest-abc-b", "--from", dir); code != exitUsage {
		t.Fatal("an unversioned target without the flag")
	}
	if code := h.run("upgrade", "plan", "itest-abc-b", "--from", dir, "--allow-unversioned"); code != exitOK ||
		!strings.Contains(h.stdout.String(), "has no release.json") || !strings.Contains(h.stdout.String(), "can't be checked for itest-abc") {
		t.Fatalf("dev build = %d %q", code, h.stdout.String())
	}
	// Two of three servers down: no server can restart.
	f.members = []map[string]any{
		{"node_id": "s1", "role": "server", "alive": true, "version": "v0.6.12", "voter": true, "leader": true},
		{"node_id": "s2", "role": "server", "alive": false, "version": "v0.6.12", "voter": true},
		{"node_id": "s3", "alive": true, "version": "v0.6.12", "voter": true},
	}
	if code := h.run("upgrade", "plan", "v0.6.13"); code != exitOK || !strings.Contains(h.stdout.String(), "1 of 3 Raft servers are down") ||
		!strings.Contains(h.stdout.String(), " mixed ") {
		t.Fatalf("quorum = %d %q", code, h.stdout.String())
	}
	// Two servers, both up: either restart leaves one of two, so apply
	// needs --allow-downtime as with one.
	f.members = []map[string]any{
		{"node_id": "s1", "role": "server", "alive": true, "version": "v0.6.12", "voter": true, "leader": true},
		{"node_id": "s2", "role": "server", "alive": true, "version": "v0.6.12", "voter": true},
	}
	if code := h.run("upgrade", "plan", "v0.6.13"); code != exitOK || !strings.Contains(h.stdout.String(), "two Raft servers") ||
		!strings.Contains(h.stdout.String(), "--allow-downtime") {
		t.Fatalf("two voters = %d %q", code, h.stdout.String())
	}
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"upgrade", "plan"}, exitUsage, "plan needs one version"},
		{[]string{"upgrade", "plan", "v0.6.13", "--batch", "0"}, exitUsage, "would never upgrade"},
		{[]string{"upgrade", "plan", "v0.6.13", "--pause-after", "-2"}, exitUsage, "must not be negative"},
		{[]string{"upgrade", "plan", "v0.6.13", "-o", "wide"}, exitUsage, "-o must be json or yaml"},
		{[]string{"upgrade", "plan", "v0.6.13", "--arch", "A"}, exitUsage, "not a CPU type"},
		{[]string{"upgrade", "plan", "v0.6.13", "--nope"}, exitUsage, "nope"},
		{[]string{"upgrade", "plan", "v9.9.9"}, exitError, "not published"},
	} {
		if code := h.run(tc.args...); code != tc.code || !strings.Contains(h.stderr.String(), tc.want) {
			t.Errorf("%v = %d %q", tc.args, code, h.stderr.String())
		}
	}
	// The members route failing ends plan.
	f.members = nil
	f.noRoutes = false
	if code := h.run("upgrade", "plan", "v0.6.13", "--json"); code != exitOK {
		t.Fatalf("empty fleet = %d %s", code, h.stderr.String())
	}
	var p upgradePlan
	if err := json.Unmarshal([]byte(h.stdout.String()), &p); err != nil || len(p.Nodes) != 0 {
		t.Fatalf("empty plan = %+v", p)
	}
}

type metaMap map[string]*release.Metadata

func (m metaMap) meta(_ context.Context, version, _ string) (*release.Metadata, error) {
	if v, ok := m[version]; ok {
		return v, nil
	}
	return nil, errors.New("offline")
}

func TestStepChain(t *testing.T) {
	ms := metaMap{
		"v0.8.0":  releaseMeta("v0.8.0", "v0.7.0", "x", []int{1}),
		"v0.7.0":  releaseMeta("v0.7.0", "v0.6.12", "x", []int{1}),
		"v0.6.12": releaseMeta("v0.6.12", "v0.6.11", "x", []int{1}),
	}
	target := releaseMeta("v0.9.0", "v0.8.0", "x", []int{1})
	if got := strings.Join(stepChain(context.Background(), ms, target, "v0.6.11"), ","); got != "v0.6.12,v0.7.0,v0.8.0" {
		t.Fatalf("chain = %s", got)
	}
	if got := strings.Join(stepChain(context.Background(), ms, target, "v0.7.5"), ","); got != "v0.8.0" {
		t.Fatalf("short chain = %s", got)
	}
	// A loop in the metadata does not spin.
	loop := metaMap{"v1.0.0": releaseMeta("v1.0.0", "v1.0.0", "x", []int{1})}
	if got := stepChain(context.Background(), loop, releaseMeta("v2.0.0", "v1.0.0", "x", []int{1}), "v0.1.0"); len(got) != 1 {
		t.Fatalf("loop = %v", got)
	}
	if lowest([]string{"v0.6.12", "v0.6.9", "v0.7.0"}) != "v0.6.9" {
		t.Fatal("lowest")
	}
}

// The count of sandboxes a restart stops or loses: paged, capped, and a
// failed count is a warning, never silence.
func TestUpgradePlanCountsRestartLosers(t *testing.T) {
	var p upgradePlan
	p.countLosers(planLosers{}, errors.New("boom"))
	if len(p.Warnings) != 1 || !strings.Contains(p.Warnings[0], "could not count") {
		t.Fatalf("warnings = %v", p.Warnings)
	}
	p = upgradePlan{}
	p.countLosers(planLosers{Counted: true}, nil)
	if len(p.Warnings) != 0 || !p.RestartLosers.Counted {
		t.Fatalf("none: %+v", p)
	}
	p = upgradePlan{}
	p.countLosers(planLosers{WASM: 3, Isolate: 1, Counted: true, Capped: true}, nil)
	if len(p.Warnings) != 1 || !strings.HasPrefix(p.Warnings[0], "at least 3 WASM and 1 V8-isolate") {
		t.Fatalf("capped: %v", p.Warnings)
	}
	// They now keep running; only the first hand-over restarts them, and
	// nothing says a restart stops or deletes them.
	if w := p.Warnings[0]; !strings.Contains(w, "keep running") || !strings.Contains(w, "restarts once") ||
		strings.Contains(w, "deletes") || strings.Contains(w, "stops its") {
		t.Fatalf("warning = %q", w)
	}
	for _, r := range planRuntimes {
		if strings.Contains(r[0], "WASM") || strings.Contains(r[0], "isolate") {
			if !strings.HasPrefix(r[1], "keep running") {
				t.Fatalf("plan row %q = %q", r[0], r[1])
			}
		}
	}

	// Against the fake: the cap stops a list that never ends.
	h, f, _ := planHarness(t, true, "v0.6.12")
	stdFleet(f, "v0.6.12")
	pages := make([][]map[string]any, maxLoserPages+5)
	for i := range pages {
		pages[i] = []map[string]any{{"id": "w", "runtime": "wasm"}}
	}
	f.sandboxPages = pages
	if code := h.run("upgrade", "plan", "v0.6.13", "-o", "json"); code != exitOK {
		t.Fatal(h.stderr.String())
	}
	var got upgradePlan
	h.jsonOut(&got)
	if !got.RestartLosers.Capped || got.RestartLosers.WASM != maxLoserPages {
		t.Fatalf("capped count = %+v", got.RestartLosers)
	}
	// No list route: the plan still prints, with the warning.
	h2, f2, _ := planHarness(t, true, "v0.6.12")
	stdFleet(f2, "v0.6.12")
	if code := h2.run("upgrade", "plan", "v0.6.13"); code != exitOK || !strings.Contains(h2.stdout.String(), "could not count WASM and V8-isolate sandboxes") {
		t.Fatalf("no list = %d %q", code, h2.stdout.String())
	}
}
