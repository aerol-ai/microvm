//go:build integration

package suite

// Cluster rollouts, Phase 3b live gate (plans/kubectl-style-cluster-ops.md
// §9 Phase 3b row, §10; UC-641..657). The cluster runs build A (this tree,
// the harness's stamp); build B is the same tree with another version
// stamp, built here. The cases drive the public upgrade API with the
// upgradewire types and run in source order, each on the state the one
// before left:
//
//	01 leader transfer              UC-641
//	02 upload routes (build B)      UC-656
//	03 a node that can't stage      UC-650, UC-645
//	04 --pause-after 1, mixed       UC-651, UC-643
//	05 a forced failure on a node   UC-644
//	06 finish, leader upgraded,     UC-652, UC-653, UC-657
//	   no restarts, no failover
//	07 rollback to A                UC-654
//	08 source release + finalize    UC-655, UC-642
//	09 skipped nodes after a        UC-658
//	   rollback
//	10 apply again after a failed   UC-659
//	   rollback goes forward
//
// 09 and 10 (issue #1795) use build D: the build the cluster runs when they
// start, with "-d" added to its version. They need only a finished rollout
// (or none) and no cordoned node, so each one also runs alone. 10 ends
// finalized on D, so the file after this one starts from a finished
// rollout, as it did before.
//
// Every node restarts several times: run it alone,
// AEROL_TEST_RUN='TestRolloutLive' on cluster-rollout (a copy of cluster-hetero-lite
// under its own name: the harness keys Terraform state by scenario name). The file sorts
// last so a full pass runs it after everything else.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/integration-tests/suite/harness"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
	microvm "github.com/aerol-ai/microvm/sdk/go/pkg/microvm"
	sdktypes "github.com/aerol-ai/microvm/sdk/go/pkg/types"
)

// rolloutLiveState is what one case leaves for the next.
type rolloutLiveState struct {
	versionA, versionB string
	filesB             map[string]string // asset -> sha256
	buildDir           string
	rolloutID          string
	firstLeader        string
	// sandboxes made before the first restart: id -> (owner, pid 1 start)
	sandboxes map[string]liveSandbox
	stageFail harness.IntegrationNode
	failNode  harness.IntegrationNode
	ready     bool
}

type liveSandbox struct {
	sb    *microvm.Sandbox
	owner string
	start string
}

var rl rolloutLiveState

func requireRolloutLive(t *testing.T) (*harness.Client, *harness.IntegrationTargets) {
	t.Helper()
	if !harness.DisruptiveAllowed() {
		t.Skip("disruptive tests disabled: a rollout restarts every node")
	}
	targets := harness.LoadIntegrationTargets()
	if targets == nil {
		t.Skip("AEROL_INTEGRATION_TARGETS not set (run via integration-tests/run.sh)")
	}
	allowUnsignedUpgrades(t, targets)
	return client(t), targets
}

// unsignedUpgradesAllowed is set once every node takes unsigned builds.
var unsignedUpgradesAllowed bool

// allowUnsignedUpgrades lets every node install this tree's dev builds:
// they carry no release signature, and a node refuses an upgrade the
// release key did not sign (internal/nodeupgrade/signature.go). The
// switch is SB_UPGRADE_ALLOW_UNSIGNED=true in an env file the upgrader
// reads when it starts (nodeupgrade.NodeEnvFiles), so nothing restarts. A
// node setting, as no API request can turn the check off. It goes in
// local.env, never sandboxd.env or cluster.env (harness.WithNodeEnv says
// why), and the nodes keep it: they are the run's own.
func allowUnsignedUpgrades(t *testing.T, targets *harness.IntegrationTargets) {
	t.Helper()
	if unsignedUpgradesAllowed || targets == nil {
		return
	}
	const line, file = "SB_UPGRADE_ALLOW_UNSIGNED=true", "/etc/sandboxd/local.env"
	for _, n := range targets.Nodes {
		if _, ok := harness.SSHTarget(n); ok {
			sshRoot(t, n, "grep -qx '"+line+"' "+file+" 2>/dev/null || echo '"+line+"' >> "+file)
		}
	}
	unsignedUpgradesAllowed = true
}

// requirePrevious skips a case whose setup an earlier case did not finish.
func requirePrevious(t *testing.T) {
	t.Helper()
	if !rl.ready {
		t.Fatal("an earlier rollout case did not finish; this case needs its state")
	}
}

// upgradeCall sends one upgrade API call with the scenario's token and
// returns the status and body.
func upgradeCall(t *testing.T, method, path string, body any) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, sc.BaseURL+path, rd)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+sc.PAT)
		req.Header.Set("Content-Type", "application/json")
		resp, err := harness.HTTPClient(time.Minute).Do(req)
		if err == nil {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
			resp.Body.Close()
			// The leader may be restarting: the API answers 502/503 for a
			// moment, or, from a leader whose gossip hasn't caught up with
			// the node that forwarded the call, a plain-text 403 "cluster
			// peer not in membership". A command is idempotent (§6.6), so a
			// retry is safe.
			pending := resp.StatusCode == http.StatusForbidden && strings.Contains(string(b), "cluster peer not in membership")
			if (resp.StatusCode == http.StatusBadGateway || resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusGatewayTimeout || pending) && attempt < 20 {
				time.Sleep(3 * time.Second)
				if body != nil {
					b2, _ := json.Marshal(body)
					rd = bytes.NewReader(b2)
				}
				continue
			}
			return resp.StatusCode, b
		}
		if attempt >= 20 {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		time.Sleep(3 * time.Second)
		if body != nil {
			b2, _ := json.Marshal(body)
			rd = bytes.NewReader(b2)
		}
	}
}

func getRollout(t *testing.T) (*upgradewire.Rollout, int) {
	t.Helper()
	code, b := upgradeCall(t, http.MethodGet, upgradewire.ClusterUpgradePath, nil)
	if code != http.StatusOK {
		return nil, code
	}
	var r upgradewire.Rollout
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatalf("decode rollout: %v: %s", err, b)
	}
	return &r, code
}

func rolloutNodes(r *upgradewire.Rollout) string {
	var parts []string
	for _, n := range r.Nodes {
		s := n.NodeID + "=" + n.State
		if n.Error != "" {
			s += "(" + n.Error + ")"
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, " ")
}

// waitRollout polls the rollout until done says so, logging each change.
func waitRollout(t *testing.T, timeout time.Duration, what string, done func(*upgradewire.Rollout) bool) *upgradewire.Rollout {
	t.Helper()
	deadline := time.Now().Add(timeout)
	last := ""
	for {
		r, code := getRollout(t)
		if r != nil {
			now := r.State + " | " + rolloutNodes(r)
			if now != last {
				t.Logf("rollout %s: %s", r.ID, now)
				last = now
			}
			if done(r) {
				return r
			}
		} else {
			t.Logf("GET rollout = %d", code)
		}
		if time.Now().After(deadline) {
			t.Fatalf("rollout did not reach %s within %s (last: %s)", what, timeout, last)
		}
		time.Sleep(5 * time.Second)
	}
}

func inState(states ...string) func(*upgradewire.Rollout) bool {
	return func(r *upgradewire.Rollout) bool {
		for _, s := range states {
			if r.State == s {
				return true
			}
		}
		return false
	}
}

// memberVersions maps every alive member to the build it gossips.
func memberVersions(t *testing.T, c *harness.Client) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, m := range listNodeViews(t, c) {
		if m.Alive {
			out[m.NodeID] = m.Version
		}
	}
	return out
}

func currentLeader(t *testing.T, c *harness.Client) string {
	t.Helper()
	for _, m := range listNodeViews(t, c) {
		if m.Leader {
			return m.NodeID
		}
	}
	return ""
}

// waitMemberOn waits until the member list shows id alive on version. A
// node that just restarted is missing from the list for a few seconds (a
// restart leaves gossip), so a single read right after it reads "" (UC-644,
// 2026-11-09).
func waitMemberOn(t *testing.T, c *harness.Client, id, version string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		vs := memberVersions(t, c)
		if vs[id] == version {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s gossips %q, want %s: %v", id, vs[id], version, vs)
		}
		time.Sleep(3 * time.Second)
	}
}

// waitLeader waits until the member list names a leader other than not
// ("" accepts any) and returns it. Right after a leader hands off and
// restarts, the answering server may not have the new leader yet.
func waitLeader(t *testing.T, c *harness.Client, not string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if l := currentLeader(t, c); l != "" && l != not {
			return l
		}
		if time.Now().After(deadline) {
			t.Fatalf("no leader other than %q within %s", not, timeout)
		}
		time.Sleep(2 * time.Second)
	}
}

// waitAllOn waits until every alive member gossips version.
func waitAllOn(t *testing.T, c *harness.Client, version string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		vs := memberVersions(t, c)
		all := len(vs) > 0
		for _, v := range vs {
			if v != version {
				all = false
			}
		}
		if all {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("members never all reported %s: %v", version, vs)
		}
		time.Sleep(5 * time.Second)
	}
}

// buildB builds this tree's sandboxd and toolboxd for linux/amd64 with
// version stamped in, the way integration-tests/lib/build.sh does (zig as
// the C cross compiler, since sandboxd needs CGO for sqlite), stripped so
// the upload is smaller.
func buildB(t *testing.T, version string) (string, map[string]string) {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..", "..")
	dir := filepath.Join(root, "integration-tests", ".build", "rollout-"+version)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	ldflags := "-s -w -X github.com/aerol-ai/microvm/internal/version.Version=" + version
	builds := []struct {
		out, pkg string
		cgo      bool
	}{{"sandboxd_linux_amd64", "./cmd/sandboxd", true}, {"toolboxd_linux_amd64", "./cmd/toolboxd", false}}
	files := map[string]string{}
	for _, b := range builds {
		out := filepath.Join(dir, b.out)
		if _, err := os.Stat(out); err != nil {
			cmd := exec.Command("go", "build", "-trimpath", "-ldflags", ldflags, "-o", out, b.pkg)
			cmd.Dir = root
			env := append(os.Environ(), "GOOS=linux", "GOARCH=amd64")
			if b.cgo {
				env = append(env, "CGO_ENABLED=1", "CC=zig cc -target x86_64-linux-gnu.2.31", "CXX=zig c++ -target x86_64-linux-gnu.2.31")
			} else {
				env = append(env, "CGO_ENABLED=0")
			}
			cmd.Env = env
			if outb, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("build %s: %v\n%s", b.out, err, outb)
			}
		}
		raw, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		files[b.out] = hex.EncodeToString(sum[:])
	}
	return dir, files
}

// putFile uploads one file to the leader (PUT …/files/{sha256}).
func putFile(t *testing.T, sum string, body io.Reader, size int64) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, sc.BaseURL+upgradewire.ClusterUpgradeFilesPath+"/"+sum, body)
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = size
	req.Header.Set("Authorization", "Bearer "+sc.PAT)
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := harness.HTTPClient(20 * time.Minute).Do(req)
	if err != nil {
		t.Fatalf("PUT %s: %v", sum, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, string(b)
}

func headFile(t *testing.T, sum string) int {
	t.Helper()
	code, _ := upgradeCall(t, http.MethodHead, upgradewire.ClusterUpgradeFilesPath+"/"+sum, nil)
	return code
}

// uploadBuild puts a build's files in the leader's store. The PUTs run
// from a node inside AWS (client_in_vpc_test.go): the files go to S3 once
// (never scp) and the node sends them to the upload route. A file the
// leader already has is not sent again. It returns the node and the folder
// the files are in there.
func uploadBuild(t *testing.T, version, dir string, files map[string]string) (harness.IntegrationNode, string) {
	t.Helper()
	client := clientNode(t)
	var local []string
	for name := range files {
		local = append(local, filepath.Join(dir, name))
	}
	sort.Strings(local)
	staged := clientRoot + "/b-" + version
	stageOnNode(t, client, staged, local...)
	for name, sum := range files {
		if headFile(t, sum) == http.StatusOK {
			continue
		}
		start := time.Now()
		code, body := putFileFromNode(t, client, staged+"/"+name, sum)
		if code != http.StatusCreated && code != http.StatusOK {
			t.Fatalf("PUT %s = %d %s", name, code, body)
		}
		t.Logf("uploaded %s from %s in %s: %d", name, client.Name, time.Since(start).Round(time.Second), code)
	}
	return client, staged
}

// sshRoot runs script as root on node and fails the case on error.
func sshRoot(t *testing.T, node harness.IntegrationNode, script string) string {
	t.Helper()
	target, ok := harness.SSHTarget(node)
	if !ok {
		t.Fatalf("no SSH address for %s", node.Name)
	}
	out, err := harness.SSHRun(t, target, "sudo bash -c "+shellQuote(script))
	if err != nil {
		t.Fatalf("ssh %s: %v\n%s", node.Name, err, out)
	}
	return out
}

// rolloutNodesOfRole returns the SSH-reachable targets of role, in name order.
func rolloutNodesOfRole(t *testing.T, targets *harness.IntegrationTargets, role string) []harness.IntegrationNode {
	t.Helper()
	var out []harness.IntegrationNode
	for _, n := range targets.Nodes {
		if strings.EqualFold(n.Role, role) {
			if _, ok := harness.SSHTarget(n); ok {
				out = append(out, n)
			}
		}
	}
	return out
}

func applyB(source string) upgradewire.ApplyRequest {
	return upgradewire.ApplyRequest{
		Version: rl.versionB, Files: rl.filesB, Source: source, Hold: true, Batch: "1", PauseAfter: 1,
		NodeTimeout: "10m", AllowUnversioned: true,
	}
}

// keptSandbox creates a sandbox that outlives the case that made it: the
// later cases check it kept its PID 1 through every restart. The last case
// destroys it (destroyKeptSandboxes).
func keptSandbox(t *testing.T, c *harness.Client, name string) *microvm.Sandbox {
	t.Helper()
	public := true
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	sb, err := c.SDK().Create(ctx, sdktypes.CreateSandboxOptions{Name: name, Image: harness.DefaultImage, AllowPublicTraffic: &public})
	if err != nil {
		t.Fatalf("create sandbox: %v", err)
	}
	return sb
}

func destroyKeptSandboxes(t *testing.T, c *harness.Client) {
	for id := range rl.sandboxes {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		if err := c.SDK().Destroy(ctx, id); err != nil {
			t.Logf("cleanup: destroy sandbox %s: %v", id, err)
		}
		cancel()
	}
}

// pid1Start is the start time of the sandbox's PID 1, in clock ticks since
// boot: it changes only if the container restarts.
func pid1Start(t *testing.T, sb *microvm.Sandbox) string {
	t.Helper()
	return strings.TrimSpace(execOK(t, sb, "cut -d' ' -f22 /proc/1/stat"))
}

// UC-641 — POST /v1/cluster/leader/transfer moves Raft leadership to
// another voter.
func TestRolloutLive01LeaderTransfer(t *testing.T) {
	harness.Require(t, sc, "UC-641")
	c, _ := requireRolloutLive(t)
	before := currentLeader(t, c)
	if before == "" {
		t.Fatal("no leader in the member list")
	}
	code, b := upgradeCall(t, http.MethodPost, upgradewire.ClusterLeaderTransferPath, upgradewire.LeaderTransferRequest{})
	if code != http.StatusOK {
		t.Fatalf("transfer = %d %s", code, b)
	}
	var out upgradewire.LeaderTransferResponse
	if err := json.Unmarshal(b, &out); err != nil || out.Leader == "" || out.Leader == before || out.Term == 0 {
		t.Fatalf("transfer answer %s (was %s)", b, before)
	}
	deadline := time.Now().Add(time.Minute)
	for currentLeader(t, c) != out.Leader {
		if time.Now().After(deadline) {
			t.Fatalf("members never showed %s as leader", out.Leader)
		}
		time.Sleep(2 * time.Second)
	}
	t.Logf("leadership moved %s -> %s (term %d)", before, out.Leader, out.Term)
}

// UC-656 — the upload routes: PUT stores a file under its SHA-256 (201,
// then 200 for a repeat), HEAD answers 200 for a stored file and 404 for a
// missing one, a body that does not hash to its path is refused with 400
// hash_mismatch, and a path that is not 64 hex digits is a 400.
func TestRolloutLive02UploadRoutes(t *testing.T) {
	harness.Require(t, sc, "UC-656")
	c, _ := requireRolloutLive(t)
	vs := memberVersions(t, c)
	for _, v := range vs {
		rl.versionA = v
		break
	}
	for id, v := range vs {
		if v != rl.versionA {
			t.Fatalf("the cluster does not run one build: %s runs %s, others %s", id, v, rl.versionA)
		}
	}
	rl.versionB = rl.versionA + "-b"
	rl.buildDir, rl.filesB = buildB(t, rl.versionB)
	t.Logf("build A %s, build B %s: %v", rl.versionA, rl.versionB, rl.filesB)
	client, staged := uploadBuild(t, rl.versionB, rl.buildDir, rl.filesB)
	for name, sum := range rl.filesB {
		if code := headFile(t, sum); code != http.StatusOK {
			t.Fatalf("HEAD %s = %d after upload", name, code)
		}
		if code, body := putFileFromNode(t, client, staged+"/"+name, sum); code != http.StatusOK {
			t.Fatalf("repeat PUT %s = %d %s, want 200", name, code, body)
		}
	}
	missing := strings.Repeat("0", 64)
	if code := headFile(t, missing); code != http.StatusNotFound {
		t.Fatalf("HEAD of a missing file = %d", code)
	}
	if code, body := putFile(t, missing, strings.NewReader("not that file"), 13); code != http.StatusBadRequest || !strings.Contains(body, upgradewire.ErrCodeHashMismatch) {
		t.Fatalf("PUT with the wrong hash = %d %s", code, body)
	}
	if code, _ := upgradeCall(t, http.MethodHead, upgradewire.ClusterUpgradeFilesPath+"/NOT-HEX", nil); code != http.StatusBadRequest {
		t.Fatalf("HEAD with a bad path = %d", code)
	}
	rl.ready = true
}

// UC-650 — a node that can't stage fails the rollout before any node
// restarts: the rollout ends failed naming that node, and every member
// still runs build A. Applying the same version again after the fix sends
// the rollout back to staging. UC-645 — the rollout shows the active
// cluster version: written once every server ran this build, at A.
func TestRolloutLive03StageFailureStopsEarly(t *testing.T) {
	harness.Require(t, sc, "UC-650", "UC-645")
	c, targets := requireRolloutLive(t)
	requirePrevious(t)
	rl.ready = false
	workers := rolloutNodesOfRole(t, targets, "worker")
	if len(workers) < 3 {
		t.Skipf("needs 3 SSH-reachable workers, have %d", len(workers))
	}
	// Sandboxes made now must outlive every restart (UC-653).
	rl.sandboxes = map[string]liveSandbox{}
	for i := 0; i < 2; i++ {
		sb := keptSandbox(t, c, fmt.Sprintf("%s-%d", harness.UniqueName(sc, t), i))
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		owner, err := c.OwnerNodeID(ctx, sb.ID)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		execOK(t, sb, "echo kept > /tmp/uc653")
		rl.sandboxes[sb.ID] = liveSandbox{sb: sb, owner: owner, start: pid1Start(t, sb)}
	}
	rl.stageFail = workers[len(workers)-1]
	sshRoot(t, rl.stageFail, "mkdir -p /var/lib/sandboxd/upgrade/files && rm -f /var/lib/sandboxd/upgrade/files/* && chattr +i /var/lib/sandboxd/upgrade/files")
	defer sshRoot(t, rl.stageFail, "chattr -i /var/lib/sandboxd/upgrade/files")
	rl.firstLeader = currentLeader(t, c)

	code, b := upgradeCall(t, http.MethodPost, upgradewire.ClusterUpgradePath, applyB(upgradewire.SourceUpload))
	if code != http.StatusCreated {
		t.Fatalf("apply = %d %s", code, b)
	}
	var created upgradewire.Rollout
	_ = json.Unmarshal(b, &created)
	rl.rolloutID = created.ID
	if created.Caller == "" || created.Batch != "1" || created.PauseAfter != 1 || !created.Hold {
		t.Fatalf("created rollout = %+v", created)
	}
	if created.ActiveFSMOpsVersion < 13 || created.ActiveVersion != rl.versionA {
		t.Fatalf("active version on the rollout = %q fv %d, want %s and >= 13", created.ActiveVersion, created.ActiveFSMOpsVersion, rl.versionA)
	}
	r := waitRollout(t, 10*time.Minute, "failed", inState(upgradewire.StateFailed, upgradewire.StateRunning))
	if r.State != upgradewire.StateFailed {
		t.Fatalf("rollout = %s, want failed at staging: %s", r.State, rolloutNodes(r))
	}
	failed := ""
	for _, n := range r.Nodes {
		switch n.State {
		case upgradewire.NodeUpgrading, upgradewire.NodeDone:
			if n.Version != rl.versionA {
				t.Fatalf("node %s moved to %s after a stage failure", n.NodeID, n.State)
			}
		case upgradewire.NodeFailed:
			failed = n.NodeID + ": " + n.Error
		}
	}
	if failed == "" || !strings.Contains(r.Error, "stage") {
		t.Fatalf("no node failed to stage: %s (%s)", rolloutNodes(r), r.Error)
	}
	t.Logf("stage failure: %s", failed)
	for id, v := range memberVersions(t, c) {
		if v != rl.versionA {
			t.Fatalf("%s runs %s after a stage failure", id, v)
		}
	}
	rl.ready = true
}

// UC-651 — --pause-after 1: the first worker batch is one worker, and the
// rollout pauses once it is done, after the servers (the leader last, after
// a hand-off) and the ingress node. UC-643 — the mixed-version window
// works: while A and B run side by side, a new sandbox starts and the old
// ones answer exec.
func TestRolloutLive04PauseAfterCanary(t *testing.T) {
	harness.Require(t, sc, "UC-651", "UC-643")
	c, targets := requireRolloutLive(t)
	requirePrevious(t)
	rl.ready = false
	code, b := upgradeCall(t, http.MethodPost, upgradewire.ClusterUpgradePath, applyB(upgradewire.SourceUpload))
	if code != http.StatusOK {
		t.Fatalf("apply again = %d %s, want 200 (the failed rollout restages)", code, b)
	}
	r := waitRollout(t, 30*time.Minute, "paused", inState(upgradewire.StatePaused, upgradewire.StateFailed))
	if r.State != upgradewire.StatePaused || r.ID != rl.rolloutID {
		t.Fatalf("rollout = %s (%s): %s", r.State, r.ID, rolloutNodes(r))
	}
	workersDone := 0
	for _, n := range r.Nodes {
		if n.Role == "worker" && n.State == upgradewire.NodeDone {
			workersDone++
		}
		if n.Role != "worker" && n.State != upgradewire.NodeDone {
			t.Fatalf("paused before %s (%s) was done", n.NodeID, n.Role)
		}
	}
	if workersDone != 1 {
		t.Fatalf("paused after %d workers, want exactly 1: %s", workersDone, rolloutNodes(r))
	}
	// Still paused a little later: nothing moves without resume.
	time.Sleep(20 * time.Second)
	if r2, _ := getRollout(t); r2.State != upgradewire.StatePaused {
		t.Fatalf("a paused rollout moved on: %s", r2.State)
	}
	vs := memberVersions(t, c)
	onA, onB := 0, 0
	for _, v := range vs {
		switch v {
		case rl.versionA:
			onA++
		case rl.versionB:
			onB++
		}
	}
	if onA == 0 || onB == 0 {
		t.Fatalf("not a mixed-version window: %v", vs)
	}
	sb := c.NewSandbox(t, sdktypes.CreateSandboxOptions{Name: harness.UniqueName(sc, t)})
	execOK(t, sb, "true")
	for id, s := range rl.sandboxes {
		if out := execOK(t, s.sb, "cat /tmp/uc653"); !strings.Contains(out, "kept") {
			t.Fatalf("sandbox %s lost its file: %q", id, out)
		}
	}
	// Keep a copy of build B on every server for UC-655 while their
	// stores hold it (the store prunes unused files after an hour).
	for _, s := range rolloutNodesOfRole(t, targets, "server") {
		var script strings.Builder
		fmt.Fprintf(&script, "set -e; mkdir -p /var/tmp/aerolvm-rel/%s; ", rl.versionB)
		for name, sum := range rl.filesB {
			fmt.Fprintf(&script, "cp /var/lib/sandboxd/upgrade/files/%s /var/tmp/aerolvm-rel/%s/%s; ", sum, rl.versionB, name)
		}
		sshRoot(t, s, script.String())
	}
	rl.ready = true
}

// UC-644 — a node whose upgrade fails during apply is rolled back by its
// own upgrader: the new toolboxd swapped in first is put back, the old
// sandboxd starts again, the node stays a live member on build A, and the
// rollout ends failed naming it.
func TestRolloutLive05ForcedFailureRollsNodeBack(t *testing.T) {
	harness.Require(t, sc, "UC-644")
	c, targets := requireRolloutLive(t)
	requirePrevious(t)
	rl.ready = false
	r, _ := getRollout(t)
	byID := map[string]upgradewire.RolloutNode{}
	for _, n := range r.Nodes {
		byID[n.NodeID] = n
	}
	// The next worker in line: the lowest batch still pending.
	var next harness.IntegrationNode
	nextBatch := 1 << 30
	for _, w := range rolloutNodesOfRole(t, targets, "worker") {
		id := heteroNodeID(t, c, targets, w.Name)
		n, ok := byID[id]
		if ok && n.State != upgradewire.NodeDone && n.Batch < nextBatch {
			next, nextBatch = w, n.Batch
		}
	}
	if next.Name == "" {
		t.Fatal("no worker left to upgrade")
	}
	rl.failNode = next
	nextID := heteroNodeID(t, c, targets, next.Name)
	sshRoot(t, next, "chattr +i /usr/local/bin/sandboxd")
	restored := false
	defer func() {
		if !restored {
			sshRoot(t, next, "chattr -i /usr/local/bin/sandboxd")
		}
	}()
	if code, b := upgradeCall(t, http.MethodPost, upgradewire.ClusterUpgradeResumePath, nil); code != http.StatusOK {
		t.Fatalf("resume = %d %s", code, b)
	}
	// A repeat of a command that took effect succeeds (§6.6).
	if code, b := upgradeCall(t, http.MethodPost, upgradewire.ClusterUpgradeResumePath, nil); code != http.StatusOK {
		t.Fatalf("second resume = %d %s", code, b)
	}
	r = waitRollout(t, 20*time.Minute, "failed", inState(upgradewire.StateFailed, upgradewire.StateDone))
	if r.State != upgradewire.StateFailed {
		t.Fatalf("rollout = %s, want failed on %s", r.State, nextID)
	}
	var fn upgradewire.RolloutNode
	for _, n := range r.Nodes {
		if n.NodeID == nextID {
			fn = n
		}
	}
	if fn.State != upgradewire.NodeFailed || !strings.Contains(fn.Error, "put the previous files back") {
		t.Fatalf("forced-failure node = %+v", fn)
	}
	out := sshRoot(t, next, "sha256sum /usr/local/bin/toolboxd | cut -d' ' -f1; curl -fsS http://127.0.0.1:21212/health")
	if strings.Contains(out, rl.filesB["toolboxd_linux_amd64"]) || !strings.Contains(out, rl.versionA) {
		t.Fatalf("%s did not go back to build A: %s", next.Name, out)
	}
	// The node has just restarted its old sandboxd, and a restart leaves
	// gossip: it is listed again a few seconds after /health answers.
	waitMemberOn(t, c, nextID, rl.versionA, 2*time.Minute)
	sshRoot(t, next, "chattr -i /usr/local/bin/sandboxd")
	restored = true
	rl.ready = true
}

// UC-652 — the rollout runs in the cluster: applied again, it finishes
// with no client attached (this case only polls), every member runs B, and
// the leader that started it was upgraded too, after handing leadership
// off. UC-653 — zero container restarts and no failover: every sandbox made
// before the first restart keeps its owner, its PID 1 and its files.
// UC-657 — commands answer per §6.6: another target is refused with
// rollout_conflict while a held rollout is done, stop and resume refuse a
// done rollout, and GET shows every node done.
func TestRolloutLive06FinishesAndKeepsSandboxes(t *testing.T) {
	harness.Require(t, sc, "UC-652", "UC-653", "UC-657")
	c, _ := requireRolloutLive(t)
	requirePrevious(t)
	rl.ready = false
	if code, b := upgradeCall(t, http.MethodPost, upgradewire.ClusterUpgradePath, applyB(upgradewire.SourceUpload)); code != http.StatusOK {
		t.Fatalf("apply again = %d %s", code, b)
	}
	r := waitRollout(t, 40*time.Minute, "done", inState(upgradewire.StateDone, upgradewire.StateFailed))
	if r.State != upgradewire.StateDone {
		t.Fatalf("rollout = %s: %s (%s)", r.State, rolloutNodes(r), r.Error)
	}
	for _, n := range r.Nodes {
		if n.State != upgradewire.NodeDone {
			t.Fatalf("node %s is %s in a done rollout", n.NodeID, n.State)
		}
	}
	waitAllOn(t, c, rl.versionB, 5*time.Minute)
	waitLeader(t, c, "", time.Minute)
	found := false
	for _, n := range r.Nodes {
		if n.NodeID == rl.firstLeader && n.State == upgradewire.NodeDone {
			found = true
		}
	}
	if !found {
		t.Fatalf("the first leader %s was not upgraded", rl.firstLeader)
	}
	for id, s := range rl.sandboxes {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		owner, err := c.OwnerNodeID(ctx, id)
		cancel()
		if err != nil || owner != s.owner {
			t.Fatalf("sandbox %s moved from %s to %q (%v): a failover during the rollout", id, s.owner, owner, err)
		}
		if got := pid1Start(t, s.sb); got != s.start {
			t.Fatalf("sandbox %s restarted: PID 1 started at %s, was %s", id, got, s.start)
		}
		if out := execOK(t, s.sb, "cat /tmp/uc653"); !strings.Contains(out, "kept") {
			t.Fatalf("sandbox %s lost its file", id)
		}
	}
	other := applyB(upgradewire.SourceUpload)
	other.Version = rl.versionB + "-other"
	if code, b := upgradeCall(t, http.MethodPost, upgradewire.ClusterUpgradePath, other); code != http.StatusConflict || !strings.Contains(string(b), upgradewire.ErrCodeRolloutConflict) {
		t.Fatalf("apply another target while done = %d %s", code, b)
	}
	for _, p := range []string{upgradewire.ClusterUpgradeStopPath, upgradewire.ClusterUpgradeResumePath} {
		if code, b := upgradeCall(t, http.MethodPost, p, nil); code != http.StatusConflict {
			t.Fatalf("%s on a done rollout = %d %s", p, code, b)
		}
	}
	if code, b := upgradeCall(t, http.MethodPost, upgradewire.ClusterUpgradePath, applyB(upgradewire.SourceUpload)); code != http.StatusOK || !strings.Contains(string(b), rl.rolloutID) {
		t.Fatalf("apply the same target while done = %d %s", code, b)
	}
	rl.ready = true
}

// UC-654 — rollback puts every node back on build A: workers first, the
// servers last, and the rollout ends rolled-back with the sandboxes kept.
func TestRolloutLive07Rollback(t *testing.T) {
	harness.Require(t, sc, "UC-654")
	c, _ := requireRolloutLive(t)
	requirePrevious(t)
	rl.ready = false
	if code, b := upgradeCall(t, http.MethodPost, upgradewire.ClusterUpgradeRollbackPath, nil); code != http.StatusOK || !strings.Contains(string(b), upgradewire.StateRollingBack) {
		t.Fatalf("rollback = %d %s", code, b)
	}
	r := waitRollout(t, 40*time.Minute, "rolled-back", inState(upgradewire.StateRolledBack, upgradewire.StateFailed))
	if r.State != upgradewire.StateRolledBack || r.Direction != upgradewire.DirectionRollback {
		t.Fatalf("rollback = %s: %s (%s)", r.State, rolloutNodes(r), r.Error)
	}
	waitAllOn(t, c, rl.versionA, 5*time.Minute)
	if code, b := upgradeCall(t, http.MethodPost, upgradewire.ClusterUpgradeRollbackPath, nil); code != http.StatusOK {
		t.Fatalf("second rollback = %d %s", code, b)
	}
	for id, s := range rl.sandboxes {
		if got := pid1Start(t, s.sb); got != s.start {
			t.Fatalf("sandbox %s restarted during the rollback", id)
		}
	}
	rl.ready = true
}

// UC-655 — source release: servers download from SB_RELEASE_URL and
// workers and the ingress node copy from servers only; without --hold the
// rollout finalizes by itself: every node runs its one-way migrations and
// the rollout ends finalized. UC-642 — the active cluster version moves to
// B at finalize.
func TestRolloutLive08ReleaseSourceAndFinalize(t *testing.T) {
	harness.Require(t, sc, "UC-655", "UC-642")
	c, targets := requireRolloutLive(t)
	requirePrevious(t)
	t.Cleanup(func() { destroyKeptSandboxes(t, c) })
	servers := rolloutNodesOfRole(t, targets, "server")
	// The pkill runs in a call of its own: a shell whose command line names
	// the server would match its own pattern and kill itself.
	for _, s := range servers {
		sshRoot(t, s, "pkill -f 'http[.]server 18099' || true")
		sshRoot(t, s, "nohup setsid python3 -m http.server 18099 --bind 127.0.0.1 --directory /var/tmp/aerolvm-rel > /var/tmp/aerolvm-rel.log 2>&1 < /dev/null & "+
			"sed -i '/^SB_RELEASE_URL=/d' /etc/sandboxd/sandboxd.env; echo SB_RELEASE_URL=http://127.0.0.1:18099 >> /etc/sandboxd/sandboxd.env")
	}
	defer func() {
		for _, s := range servers {
			sshRoot(t, s, "pkill -f 'http[.]server 18099' || true; sed -i '/^SB_RELEASE_URL=/d' /etc/sandboxd/sandboxd.env")
		}
	}()
	// No node holds build B now, so staging must fetch it again.
	for _, n := range targets.Nodes {
		if _, ok := harness.SSHTarget(n); ok {
			sshRoot(t, n, "rm -f /var/lib/sandboxd/upgrade/files/*")
		}
	}
	req := applyB(upgradewire.SourceRelease)
	req.Hold, req.PauseAfter, req.Batch = false, 0, "50%"
	code, b := upgradeCall(t, http.MethodPost, upgradewire.ClusterUpgradePath, req)
	if code != http.StatusCreated {
		t.Fatalf("apply after a rollback = %d %s, want a new rollout", code, b)
	}
	r := waitRollout(t, 45*time.Minute, "finalized", inState(upgradewire.StateFinalized, upgradewire.StateFailed))
	if r.State != upgradewire.StateFinalized {
		t.Fatalf("rollout = %s: %s (%s)", r.State, rolloutNodes(r), r.Error)
	}
	for _, n := range r.Nodes {
		if !n.Migrated {
			t.Fatalf("finalized with %s not migrated", n.NodeID)
		}
	}
	if r.ActiveVersion != rl.versionB || r.ActiveFSMOpsVersion < 13 {
		t.Fatalf("active version after finalize = %q fv %d, want %s", r.ActiveVersion, r.ActiveFSMOpsVersion, rl.versionB)
	}
	waitAllOn(t, c, rl.versionB, 5*time.Minute)
	// Each server fetched both files from its own release URL; nothing
	// else ever did.
	for _, s := range servers {
		log := sshRoot(t, s, "cat /var/tmp/aerolvm-rel.log")
		for name := range rl.filesB {
			if !strings.Contains(log, "GET /"+rl.versionB+"/"+name) {
				t.Fatalf("%s never fetched %s from SB_RELEASE_URL:\n%s", s.Name, name, log)
			}
		}
	}
	for _, n := range targets.Nodes {
		if strings.EqualFold(n.Role, "server") {
			continue
		}
		if _, ok := harness.SSHTarget(n); !ok {
			continue
		}
		out := sshRoot(t, n, "ls /var/lib/sandboxd/upgrade/files 2>/dev/null | wc -l; ls -d /var/tmp/aerolvm-rel 2>/dev/null || true")
		if strings.Contains(out, "aerolvm-rel") {
			t.Fatalf("%s has a release directory: only servers fetch", n.Name)
		}
	}
	if code, b := upgradeCall(t, http.MethodPost, upgradewire.ClusterUpgradeFinalizePath, nil); code != http.StatusOK {
		t.Fatalf("finalize after finalized = %d %s", code, b)
	}
	if code, b := upgradeCall(t, http.MethodPost, upgradewire.ClusterUpgradeRollbackPath, nil); code != http.StatusConflict {
		t.Fatalf("rollback after finalize = %d %s", code, b)
	}
}

// UC-658 — after a rollback, a node the rollout skipped is let back in only
// once it runs the build the cluster went back to (#1813,
// rolloutDriver.tickRolledBack). Worker W1 is down when its upgrade turn
// comes, so it stays on the base build. Worker W2 is upgraded to D, then is
// down when its rollback turn comes, so it stays on D. Both are skipped, and
// they stay skipped while they are down. W1 comes back on the base build:
// the leader uncordons it and marks it done. W2 comes back on D: it stays
// skipped and cordoned, and status names the hand rollback. Once that has
// run on W2, the leader lets it in too.
//
// A worker that is down at apply never gets an upgrade turn. The leader
// builds a new rollout's node list from gossip: once gossip has dropped the
// worker, it is not in the rollout; just after it left, it is still listed
// as down, so it is taken in and skipped at once at staging ("down when
// staging started"). Neither is the skip this case checks. That is why W1
// is stopped at the pause, after it was staged.
func TestRolloutLive09SkippedNodesAfterRollback(t *testing.T) {
	harness.Require(t, sc, "UC-658")
	c, targets := requireRolloutLive(t)
	prepRollbackCases(t, c)
	workers := liveWorkers(t, c, targets)
	if len(workers) < 2 {
		t.Skipf("needs 2 SSH-reachable live workers, have %d", len(workers))
	}
	req := rollbackApply()
	req.PauseAfter = 1
	code, b := upgradeCall(t, http.MethodPost, upgradewire.ClusterUpgradePath, req)
	if code != http.StatusCreated {
		t.Fatalf("apply %s = %d %s, want a new rollout", rb.target, code, b)
	}
	var created upgradewire.Rollout
	if err := json.Unmarshal(b, &created); err != nil {
		t.Fatalf("decode the apply answer: %v: %s", err, b)
	}
	r := waitRollout(t, 30*time.Minute, "paused", inState(upgradewire.StatePaused, upgradewire.StateFailed))
	if r.State != upgradewire.StatePaused || r.ID != created.ID {
		t.Fatalf("rollout = %s (%s): %s", r.State, r.ID, rolloutNodes(r))
	}
	// W2 is the canary worker, now on D. W1 is the next worker in line.
	var w1, w2 string
	next := 1 << 30
	for _, n := range r.Nodes {
		if _, ok := workers[n.NodeID]; !ok {
			continue
		}
		switch {
		case n.State == upgradewire.NodeDone:
			w2 = n.NodeID
		case n.Order < next:
			w1, next = n.NodeID, n.Order
		}
	}
	if w1 == "" || w2 == "" {
		t.Fatalf("no canary worker and next worker to pick: %s", rolloutNodes(r))
	}
	t.Logf("W1 (down for its upgrade turn) %s, W2 (down for its rollback turn) %s", w1, w2)
	handRollback := "sandboxd upgrade node " + rb.base + " --rollback --allow-unversioned 2>&1; echo exit=$?"
	// If the case stops after the rollback but before W2 was put back, W2
	// is left on D and cordoned, and case 10 and the next file stop at their
	// start check. Put it back by hand, as status tells an operator to. Only
	// then: before the rollback ends the cluster is mid-rollout, and one
	// node's hand rollback would not fix that. Registered before the stops,
	// so it runs after both restores (cleanups run last first).
	t.Cleanup(func() {
		r, _ := getRollout(t)
		if r == nil || r.ID != created.ID || r.State != upgradewire.StateRolledBack || memberVersions(t, c)[w2] != rb.target {
			return
		}
		t.Logf("CLEANUP: W2 %s still runs %s after the rollback; hand rollback to %s", w2, rb.target, rb.base)
		if out := sshRoot(t, workers[w2], handRollback); !strings.Contains(out, "exit=0") {
			t.Errorf("CLEANUP: hand rollback on %s:\n%s", w2, out)
			return
		}
		waitMemberOn(t, c, w2, rb.base, 5*time.Minute)
		waitLetBackIn(t, c, w2, rb.base)
	})

	restoreW1 := stopWorkerDaemon(t, c, workers[w1], w1)
	if code, b := upgradeCall(t, http.MethodPost, upgradewire.ClusterUpgradeResumePath, nil); code != http.StatusOK {
		t.Fatalf("resume = %d %s", code, b)
	}
	r = waitRollout(t, 30*time.Minute, "done", inState(upgradewire.StateDone, upgradewire.StateFailed))
	if r.State != upgradewire.StateDone {
		t.Fatalf("rollout = %s: %s (%s)", r.State, rolloutNodes(r), r.Error)
	}
	// The reason is the driver's own text (stepTier in
	// internal/cluster/rollout_driver.go).
	if n := rolloutNode(r, w1); n.State != upgradewire.NodeSkipped || !strings.Contains(n.Error, "down when its turn came") {
		t.Fatalf("W1 %s = %+v, want skipped: it was down when its turn came", w1, n)
	}

	restoreW2 := stopWorkerDaemon(t, c, workers[w2], w2)
	if code, b := upgradeCall(t, http.MethodPost, upgradewire.ClusterUpgradeRollbackPath, nil); code != http.StatusOK || !strings.Contains(string(b), upgradewire.StateRollingBack) {
		t.Fatalf("rollback = %d %s", code, b)
	}
	r = waitRollout(t, 30*time.Minute, "rolled-back", inState(upgradewire.StateRolledBack, upgradewire.StateFailed))
	if r.State != upgradewire.StateRolledBack {
		t.Fatalf("rollback = %s: %s (%s)", r.State, rolloutNodes(r), r.Error)
	}
	for _, n := range r.Nodes {
		want := upgradewire.NodeDone
		if n.NodeID == w1 || n.NodeID == w2 {
			want = upgradewire.NodeSkipped
		}
		if n.State != want {
			t.Fatalf("after the rollback %s is %s, want %s: %s", n.NodeID, n.State, want, rolloutNodes(r))
		}
	}
	waitAllOn(t, c, rb.base, 5*time.Minute)
	// Rolled back is final, and both nodes are down: the leader must write
	// nothing for them (a tick is every 2 s).
	holdRollout(t, 20*time.Second, func(r *upgradewire.Rollout) string {
		for _, id := range []string{w1, w2} {
			if n := rolloutNode(r, id); n.State != upgradewire.NodeSkipped {
				return fmt.Sprintf("%s became %s while it was down", id, n.State)
			}
		}
		return ""
	})

	// W1 is back on the base build: the leader lets it in.
	restoreW1()
	if t.Failed() {
		t.FailNow() // the restore said why
	}
	waitLetBackIn(t, c, w1, rb.base)

	// W2 is back on D: it stays out.
	restoreW2()
	if t.Failed() {
		t.FailNow()
	}
	waitMemberOn(t, c, w2, rb.target, 2*time.Minute)
	// The API answers from ingress-1, which asks a server for each node's
	// cordon and answers "not cordoned" when that one lookup fails
	// (Agent.IsNodeDrained). So one such answer is not a lost cordon: fail
	// only on two in a row (reads are 4 s apart). The rollout record comes
	// from the leader and has no such gap.
	uncordoned := 0
	holdRollout(t, 30*time.Second, func(r *upgradewire.Rollout) string {
		if n := rolloutNode(r, w2); n.State != upgradewire.NodeSkipped {
			return fmt.Sprintf("W2 %s, back on %s, became %s", w2, rb.target, n.State)
		}
		m, ok := memberView(t, c, w2)
		if ok && m.Drained {
			uncordoned = 0
			return ""
		}
		if uncordoned++; uncordoned >= 2 {
			return fmt.Sprintf("W2 %s, back on %s, is not cordoned in %d reads in a row (listed: %v)", w2, rb.target, uncordoned, ok)
		}
		t.Logf("W2 %s read as not cordoned once (listed: %v); reading again", w2, ok)
		return ""
	})
	if uncordoned > 0 { // the window ended on a single miss: read once more
		if m, ok := memberView(t, c, w2); !ok || !m.Drained {
			t.Fatalf("W2 %s, back on %s, is not cordoned in 2 reads in a row (listed: %v)", w2, rb.target, ok)
		}
	}
	// TODO(fix/cluster-rollout-cordon-owner): that PR makes status say why a
	// node back on the new build stays cordoned. Check its words here once
	// it lands. Until then this checks the parts that stay: the node's row
	// and the hand rollback status tells the operator to run.
	st := aerolvmLong(t, "upgrade", "status")
	if st.code != 0 || !statusRowHas(st.stdout, w2, upgradewire.NodeSkipped) || !strings.Contains(st.stdout, "sandboxd upgrade node "+rb.base+" --rollback") {
		t.Fatalf("status = %d, want W2 %s skipped and the hand rollback to %s:\n%s\n%s", st.code, w2, rb.base, st.stdout, st.stderr)
	}

	// The hand rollback status names, run on W2. Then the leader lets it in.
	out := sshRoot(t, workers[w2], handRollback)
	if !strings.Contains(out, "exit=0") {
		t.Fatalf("hand rollback on %s:\n%s", w2, out)
	}
	waitMemberOn(t, c, w2, rb.base, 5*time.Minute)
	waitLetBackIn(t, c, w2, rb.base)

	r, code = getRollout(t)
	if r == nil || r.State != upgradewire.StateRolledBack || r.ID != created.ID {
		t.Fatalf("rollout once both came back = %+v (GET %d), want %s rolled-back", r, code, created.ID)
	}
	for _, n := range r.Nodes {
		if n.State != upgradewire.NodeDone {
			t.Fatalf("%s is %s once both came back: %s", n.NodeID, n.State, rolloutNodes(r))
		}
	}
	waitAllOn(t, c, rb.base, 5*time.Minute)
}

// UC-659 — applying again after a failed rollback goes forward (#1809:
// RolloutCommand.Forward, cluster version 28). The rollout to D finishes
// and holds. Its rollback then fails on the last worker it walks: that
// worker's sandboxd is made immutable (chattr +i, as in UC-644), so its
// upgrader cannot swap the file and puts D back, while the workers walked
// before it are back on the base build. With the file fixed, the same apply
// answers the same rollout, turned toward D: it upgrades those workers
// again and ends done, every node on D and none cordoned. Finalize then
// makes D the active version and leaves a finished rollout behind.
func TestRolloutLive10ApplyAfterFailedRollbackGoesForward(t *testing.T) {
	harness.Require(t, sc, "UC-659")
	c, targets := requireRolloutLive(t)
	prepRollbackCases(t, c)
	workers := liveWorkers(t, c, targets)
	if len(workers) < 2 {
		t.Skipf("needs 2 SSH-reachable live workers, have %d", len(workers))
	}
	requireGoForward(t, c)
	code, b := upgradeCall(t, http.MethodPost, upgradewire.ClusterUpgradePath, rollbackApply())
	if code != http.StatusCreated {
		t.Fatalf("apply %s = %d %s, want a new rollout", rb.target, code, b)
	}
	var created upgradewire.Rollout
	if err := json.Unmarshal(b, &created); err != nil {
		t.Fatalf("decode the apply answer: %v: %s", err, b)
	}
	r := waitRollout(t, 40*time.Minute, "done", inState(upgradewire.StateDone, upgradewire.StateFailed))
	if r.State != upgradewire.StateDone {
		t.Fatalf("rollout = %s: %s (%s)", r.State, rolloutNodes(r), r.Error)
	}
	waitAllOn(t, c, rb.target, 5*time.Minute)

	// A rollback walks the workers first, in order, so the last one fails
	// after the others went back.
	var last upgradewire.RolloutNode
	for _, n := range r.Nodes {
		if _, ok := workers[n.NodeID]; ok && (last.NodeID == "" || n.Order > last.Order) {
			last = n
		}
	}
	failing := workers[last.NodeID]
	sshRoot(t, failing, "chattr +i /usr/local/bin/sandboxd")
	fixed := false
	defer func() {
		if !fixed {
			sshRoot(t, failing, "chattr -i /usr/local/bin/sandboxd")
		}
	}()
	if code, b := upgradeCall(t, http.MethodPost, upgradewire.ClusterUpgradeRollbackPath, nil); code != http.StatusOK || !strings.Contains(string(b), upgradewire.StateRollingBack) {
		t.Fatalf("rollback = %d %s", code, b)
	}
	r = waitRollout(t, 30*time.Minute, "failed", inState(upgradewire.StateFailed, upgradewire.StateRolledBack))
	if r.State != upgradewire.StateFailed || r.Direction != upgradewire.DirectionRollback {
		t.Fatalf("rollback = %s (%s), want failed on %s: %s", r.State, r.Direction, last.NodeID, rolloutNodes(r))
	}
	if n := rolloutNode(r, last.NodeID); n.State != upgradewire.NodeFailed || !strings.Contains(n.Error, "put the previous files back") {
		t.Fatalf("the failing worker = %+v", n)
	}
	var back []string
	for _, n := range r.Nodes {
		if _, ok := workers[n.NodeID]; ok && n.State == upgradewire.NodeDone && n.Version == rb.base {
			back = append(back, n.NodeID)
		}
	}
	if len(back) == 0 {
		t.Fatalf("no worker went back to %s before the failure, so going forward would restart nothing: %s", rb.base, rolloutNodes(r))
	}
	waitMemberOn(t, c, last.NodeID, rb.target, 2*time.Minute)
	sshRoot(t, failing, "chattr -i /usr/local/bin/sandboxd")
	fixed = true

	code, b = upgradeCall(t, http.MethodPost, upgradewire.ClusterUpgradePath, rollbackApply())
	if code != http.StatusOK {
		t.Fatalf("apply again after the failed rollback = %d %s, want 200: the same rollout, going forward", code, b)
	}
	var again upgradewire.Rollout
	if err := json.Unmarshal(b, &again); err != nil || again.ID != created.ID || again.Direction != upgradewire.DirectionUpgrade {
		t.Fatalf("apply again = %s (decode: %v), want rollout %s with direction upgrade", b, err, created.ID)
	}
	r = waitRollout(t, 40*time.Minute, "done", inState(upgradewire.StateDone, upgradewire.StateFailed))
	if r.State != upgradewire.StateDone || r.ID != created.ID || r.Direction != upgradewire.DirectionUpgrade {
		t.Fatalf("rollout = %s (%s, %s): %s (%s)", r.State, r.ID, r.Direction, rolloutNodes(r), r.Error)
	}
	for _, n := range r.Nodes {
		if n.State != upgradewire.NodeDone {
			t.Fatalf("%s is %s in a done rollout", n.NodeID, n.State)
		}
	}
	waitAllOn(t, c, rb.target, 5*time.Minute)
	t.Logf("back on %s before going forward, now on %s: %v", rb.base, rb.target, back)
	for _, m := range listNodeViews(t, c) {
		if m.Alive && m.Drained {
			t.Fatalf("%s is still cordoned after the rollout finished", m.NodeID)
		}
	}

	if code, b := upgradeCall(t, http.MethodPost, upgradewire.ClusterUpgradeFinalizePath, nil); code != http.StatusOK {
		t.Fatalf("finalize = %d %s", code, b)
	}
	r = waitRollout(t, 30*time.Minute, "finalized", inState(upgradewire.StateFinalized, upgradewire.StateFailed))
	if r.State != upgradewire.StateFinalized || r.ActiveVersion != rb.target {
		t.Fatalf("finalize = %s, active version %q, want %s: %s (%s)", r.State, r.ActiveVersion, rb.target, rolloutNodes(r), r.Error)
	}
}

// rb is what 09 and 10 share: the build every member ran when the first of
// them started (base), and build D, the target both apply.
var rb struct {
	base, target string
	dir          string
	files        map[string]string
}

// prepRollbackCases checks that the cluster can take a new rollout to D,
// and builds and uploads D the first time. Every live member must run one
// build, the base. The last rollout must be finished (finalized or rolled
// back), or there must be none, so the apply starts a new rollout. No live
// member may be cordoned: a rollout keeps a cordon that was on when it
// began, and these cases check the rollout's own cordons.
//
// D is the base with "-d" added to its version. It is never B (01..08) or
// C (zz_upgrade_cluster_cli_test.go), so no case applies a version that
// another rollout of the same run already used.
func prepRollbackCases(t *testing.T, c *harness.Client) {
	t.Helper()
	base := ""
	for id, v := range memberVersions(t, c) {
		if base == "" {
			base = v
		}
		if v != base {
			t.Fatalf("members run more than one build (%s runs %s, another runs %s): an earlier case left the cluster mixed", id, v, base)
		}
	}
	if base == "" {
		t.Fatal("no live member in /v1/cluster/members")
	}
	switch {
	case rb.target == "":
		rb.base, rb.target = base, base+"-d"
		rb.dir, rb.files = buildB(t, rb.target)
		t.Logf("base build %s, build D %s: %v", rb.base, rb.target, rb.files)
	case base != rb.base:
		t.Fatalf("members run %s, but the case before left them on %s", base, rb.base)
	}
	r, code := getRollout(t)
	switch {
	case r == nil && code == http.StatusNotFound:
		// No rollout yet: the apply starts the first one.
	case r == nil:
		t.Fatalf("GET rollout = %d", code)
	case r.State != upgradewire.StateFinalized && r.State != upgradewire.StateRolledBack:
		t.Fatalf("rollout %s to %s is %s: finalize it or roll it back first, so the apply starts a new one", r.ID, r.TargetVersion, r.State)
	}
	for _, m := range listNodeViews(t, c) {
		if m.Alive && m.Drained {
			t.Fatalf("%s is cordoned before the case: a rollout keeps a cordon that was on when it began, so this case cannot check its own", m.NodeID)
		}
	}
	for _, sum := range rb.files {
		if headFile(t, sum) != http.StatusOK {
			uploadBuild(t, rb.target, rb.dir, rb.files)
			break
		}
	}
}

// requireGoForward fails case 10 before it applies anything when this
// cluster cannot go forward after a failed rollback. That needs cluster
// version 28 (rolloutForwardFSMOpsVersion in internal/cluster/fsm_rollout.go);
// below it the leader refuses the second apply with 409 cluster_version, on
// purpose. Checked after the first apply, a refusal would leave the cluster
// mid-rollout. The rule is raftServersSupport's
// (internal/cluster/active_version.go): the active version decides once it
// is written; while it is 0, every Raft server's own build decides. The
// last rollout's view carries the active version; with no rollout yet, the
// member list carries each server's.
func requireGoForward(t *testing.T, c *harness.Client) {
	t.Helper()
	const forwardFV = 28
	if r, _ := getRollout(t); r != nil && r.ActiveFSMOpsVersion > 0 {
		if r.ActiveFSMOpsVersion < forwardFV {
			t.Fatalf("the active cluster version is %d, below %d: this cluster cannot go forward after a failed rollback", r.ActiveFSMOpsVersion, forwardFV)
		}
		return
	}
	voters, err := readRaftVoters(func() ([]raftMember, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		var resp struct {
			Members []raftMember `json:"members"`
		}
		err := c.GetJSON(ctx, "/v1/cluster/members", &resp)
		return resp.Members, err
	}, time.Sleep)
	if err != nil {
		t.Fatalf("%v: cannot tell whether this cluster can go forward", err)
	}
	for _, m := range voters {
		if m.FSMOpsVersion < forwardFV {
			t.Fatalf("no active cluster version yet, and server %s runs cluster version %d, below %d: this cluster cannot go forward after a failed rollback", m.NodeID, m.FSMOpsVersion, forwardFV)
		}
	}
}

// raftMember is the part of a /v1/cluster/members entry that
// requireGoForward reads.
type raftMember struct {
	NodeID        string `json:"node_id"`
	Voter         bool   `json:"voter"`
	FSMOpsVersion int    `json:"fsm_ops_version"`
}

// voterReads and voterReadWait bound how often readRaftVoters reads a
// member list with no voter: at most 12 s of waits before the case stops.
const (
	voterReads    = 5
	voterReadWait = 3 * time.Second
)

// readRaftVoters reads the member list until it names a Raft voter, at
// most voterReads times, voterReadWait apart (sleep waits; the test gives
// a fake), and returns the voters. Only a Raft server knows who votes. The
// node the suite talks to asks a server for the list; when that call
// fails, the node answers from its own gossip view, which marks no voter
// (Agent.Members in internal/cluster/agent.go). So one list with no voter
// does not mean the cluster has none, and stopping the case on it would
// end a paid run for nothing. A failed read stops at once: GetJSON has
// already retried what a restarting node gives (502, 503, 504, a refused
// or reset connection), and the rest (401, 404, a body that is not the
// list) does not change on another read. The error says what each read
// gave.
func readRaftVoters(read func() ([]raftMember, error), sleep func(time.Duration)) ([]raftMember, error) {
	var reads []string
	for i := 1; i <= voterReads; i++ {
		if i > 1 {
			sleep(voterReadWait)
		}
		members, err := read()
		if err != nil {
			reads = append(reads, fmt.Sprintf("read %d: %v", i, err))
			return nil, fmt.Errorf("reading /v1/cluster/members failed (%s)", strings.Join(reads, "; "))
		}
		var voters []raftMember
		ids := make([]string, 0, len(members))
		for _, m := range members {
			ids = append(ids, m.NodeID)
			if m.Voter {
				voters = append(voters, m)
			}
		}
		if len(voters) > 0 {
			return voters, nil
		}
		reads = append(reads, fmt.Sprintf("read %d: %d members, none marked voter [%s]", i, len(members), strings.Join(ids, " ")))
	}
	return nil, fmt.Errorf("no Raft voter in /v1/cluster/members after %d reads, %s apart (%s)", voterReads, voterReadWait, strings.Join(reads, "; "))
}

// TestReadRaftVotersReadsAgainAfterAGossipAnswer holds readRaftVoters
// offline, with a fake member list and a fake sleep: a list from gossip
// (no voter) is read again, up to 5 times, 3 s apart, with no wait before
// the first read; a failed read stops at once; and the error names what
// every read gave. CI runs it (test.yml, "Compile the live suite and run
// its offline guards").
func TestReadRaftVotersReadsAgainAfterAGossipAnswer(t *testing.T) {
	server := []raftMember{{NodeID: "server-1", Voter: true, FSMOpsVersion: 28}, {NodeID: "ingress-1", FSMOpsVersion: 28}}
	gossip := []raftMember{{NodeID: "server-1", FSMOpsVersion: 28}, {NodeID: "ingress-1", FSMOpsVersion: 28}}
	var page struct{ Members []raftMember }
	notJSON := json.Unmarshal([]byte("<html>bad gateway</html>"), &page) // the error GetJSON gives
	type answer struct {
		members []raftMember
		err     error
	}
	read, wait := "read", "sleep 3s"
	for _, tc := range []struct {
		name      string
		answers   []answer
		events    []string
		wantVoter string
		wantErr   []string
	}{
		{name: "a server's answer at once", answers: []answer{{members: server}},
			events: []string{read}, wantVoter: "server-1"},
		{name: "gossip, then a server's answer", answers: []answer{{members: gossip}, {members: gossip}, {members: server}},
			events: []string{read, wait, read, wait, read}, wantVoter: "server-1"},
		{name: "a 401 stops at once", answers: []answer{{err: fmt.Errorf("GET /v1/cluster/members: status 401: unauthorized")}},
			events: []string{read}, wantErr: []string{"read 1: GET /v1/cluster/members: status 401"}},
		{name: "a body that is not the list stops at once", answers: []answer{{err: notJSON}},
			events: []string{read}, wantErr: []string{"read 1: " + notJSON.Error()}},
		{name: "gossip, then a 404", answers: []answer{{members: gossip}, {err: fmt.Errorf("GET /v1/cluster/members: status 404: not found")}},
			events: []string{read, wait, read}, wantErr: []string{"read 1: 2 members, none marked voter [server-1 ingress-1]", "read 2: GET /v1/cluster/members: status 404"}},
		{name: "never a voter", answers: []answer{{members: gossip}},
			events:  []string{read, wait, read, wait, read, wait, read, wait, read},
			wantErr: []string{"after 5 reads, 3s apart", "read 1: 2 members, none marked voter [server-1 ingress-1]", "read 5: 2 members"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var events []string
			n := 0
			voters, err := readRaftVoters(func() ([]raftMember, error) {
				events = append(events, read)
				a := tc.answers[min(n, len(tc.answers)-1)]
				n++
				return a.members, a.err
			}, func(d time.Duration) { events = append(events, "sleep "+d.String()) })
			if !slices.Equal(events, tc.events) {
				t.Errorf("reads and waits %v, want %v", events, tc.events)
			}
			if tc.wantErr == nil {
				if err != nil || len(voters) != 1 || voters[0].NodeID != tc.wantVoter {
					t.Fatalf("voters %+v, err %v; want %s", voters, err, tc.wantVoter)
				}
				return
			}
			if err == nil {
				t.Fatalf("voters %+v, want an error", voters)
			}
			for _, want := range tc.wantErr {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not say %q", err, want)
				}
			}
		})
	}
}

// rollbackApply is the apply 09 and 10 send: build D, held at done so the
// case decides when to roll back or finalize, and one worker per batch so
// the walk follows the record's order.
func rollbackApply() upgradewire.ApplyRequest {
	return upgradewire.ApplyRequest{
		Version: rb.target, Files: rb.files, Source: upgradewire.SourceUpload, Hold: true, Batch: "1",
		NodeTimeout: "10m", AllowUnversioned: true,
	}
}

// liveWorkers maps the node id of every SSH-reachable worker that is
// listed alive to its node. A worker an earlier case deleted is not listed
// (cluster-rollout-join deletes one before this file), so it is never
// picked.
func liveWorkers(t *testing.T, c *harness.Client, targets *harness.IntegrationTargets) map[string]harness.IntegrationNode {
	t.Helper()
	views := listNodeViews(t, c)
	out := map[string]harness.IntegrationNode{}
	for _, w := range rolloutNodesOfRole(t, targets, "worker") {
		for _, m := range views {
			if m.Alive && (m.NodeID == w.Name || strings.HasSuffix(m.NodeID, "-"+w.Name)) {
				out[m.NodeID] = w
			}
		}
	}
	return out
}

// rolloutNode is the record's entry for id, or an empty one.
func rolloutNode(r *upgradewire.Rollout, id string) upgradewire.RolloutNode {
	if r != nil {
		for _, n := range r.Nodes {
			if n.NodeID == id {
				return n
			}
		}
	}
	return upgradewire.RolloutNode{}
}

// memberView is id's entry in the member list, if it is listed. A node
// that is down drops out of the list.
func memberView(t *testing.T, c *harness.Client, id string) (nodeView, bool) {
	t.Helper()
	for _, m := range listNodeViews(t, c) {
		if m.NodeID == id {
			return m, true
		}
	}
	return nodeView{}, false
}

// stopWorkerDaemon stops sandboxd on a worker, as when its host goes down
// in the middle of a rollout: the node leaves gossip, so the leader skips
// it when its turn comes. It returns the restore: start sandboxd again and
// wait for the node to rejoin. The restore runs once, and t.Cleanup runs
// it too, so a failed case never leaves the node down.
func stopWorkerDaemon(t *testing.T, c *harness.Client, node harness.IntegrationNode, id string) func() {
	t.Helper()
	requireNonSeedVictim(t, node)
	target, ok := harness.SSHTarget(node)
	if !ok {
		t.Fatalf("no SSH address for %s", node.Name)
	}
	var once sync.Once
	restore := func() { once.Do(func() { restoreNodeDaemon(t, node, target) }) }
	t.Cleanup(restore)
	harness.MarkNodeDown(node.PublicIP)
	sshRoot(t, node, "systemctl stop sandboxd")
	waitVoter(t, c, id, false)
	// The node that answered sees it down. Give the leader's own gossip
	// view a moment too, so the walk finds it down when its turn comes.
	time.Sleep(10 * time.Second)
	return restore
}

// holdRollout reads the rollout for d and fails the case as soon as check
// names a problem: for what must not change while the leader keeps ticking.
func holdRollout(t *testing.T, d time.Duration, check func(*upgradewire.Rollout) string) {
	t.Helper()
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		r, code := getRollout(t)
		if r == nil {
			t.Fatalf("GET rollout = %d", code)
		}
		if why := check(r); why != "" {
			t.Fatalf("%s: %s", why, rolloutNodes(r))
		}
		time.Sleep(4 * time.Second)
	}
}

// waitLetBackIn waits until the leader has let a skipped node back in:
// done in the rollout on version, listed alive, and not cordoned.
func waitLetBackIn(t *testing.T, c *harness.Client, id, version string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Minute)
	for {
		r, _ := getRollout(t)
		n := rolloutNode(r, id)
		m, listed := memberView(t, c, id)
		if n.State == upgradewire.NodeDone && n.Version == version && listed && m.Alive && !m.Drained {
			t.Logf("%s is back in: done on %s, not cordoned", id, version)
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s was not let back in on %s: rollout node %+v, member %+v (listed: %v)", id, version, n, m, listed)
		}
		time.Sleep(3 * time.Second)
	}
}

// statusRowHas reports whether a row of the node table aerolvm upgrade
// status prints names the node in that state.
func statusRowHas(out, id, state string) bool {
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); slices.Contains(f, id) && slices.Contains(f, state) {
			return true
		}
	}
	return false
}
