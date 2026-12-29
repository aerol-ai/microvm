package nodejoin

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
)

// dataPlaneKey is the data plane's own gossip key (base64 of 16 bytes),
// not the fake orchestrator's.
const dataPlaneKey = "ZGF0YS1wbGFuZS1rZXktMQ=="

// testWrappedRing is a wrapped data ring's shape: the join checks the file,
// and only sandboxd's boot unwraps it.
const testWrappedRing = `{"format":1,"provider":"awskms","wrapped":"YQ==","check":"AAAAAAAAAAAAAAAAAAAAAA=="}`

// remoteRig is a joinRig whose orchestrator answers remote joins and, once
// sandboxd restarts, lists the node through a gateway: the node itself and
// an orchestrator node. The node has its data plane's wrapped data ring,
// as install.sh --key-custody wrapped leaves it (no plaintext key).
//
// The fake orchestrator still puts its key in a remote answer, as one from
// before Phase 4a did: the join must install none of it.
func remoteRig(t *testing.T) *joinRig {
	t.Helper()
	r := newJoinRig(t)
	env, err := readEnvFile(r.paths.EnvFile)
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, env["SB_CREDENTIAL_ENCRYPTION_KEY_WRAPPED_PATH"], testWrappedRing)
	f, _ := os.OpenFile(r.paths.EnvFile, os.O_APPEND|os.O_WRONLY, 0)
	// A token join has no role pins (the cell that signs it holds the CA),
	// so it is a lab's, with the switch (rolePinsCheck).
	_, _ = f.WriteString("SB_SECRET_PROVIDER=awskms\nSB_SECRET_AWS_KMS_KEY_ID=alias/customer-data-ring\nSB_CREDENTIAL_KEY_CUSTODY=wrapped\n" +
		"SB_CLUSTER_INSECURE_NO_ROLE_PINS=true\n")
	_ = f.Close()
	r.srv.linkEndpoints = []string{"link.cell-1.example:443"}
	// The orchestrator never dials a remote node; a dial-back would fail.
	r.srv.dialFail = true
	r.host.onRestart = func() {
		r.api.setMembers(localMember{NodeID: "node-a", Alive: true}, localMember{NodeID: "orch-1", Role: cluster.JoinRoleServer, Alive: true})
	}
	return r
}

func TestJoinRemoteGateway(t *testing.T) {
	r := remoteRig(t)
	tok := r.srv.token(cluster.JoinRoleIngress)
	o := JoinOptions{Token: tok, Remote: true, GossipKey: dataPlaneKey, Peers: []string{" 10.0.0.6:7001 ", ""}}
	res, err := r.run(t, o)
	if err != nil {
		t.Fatalf("remote join: %v\n%s", err, r.out.String())
	}
	if res.Role != cluster.JoinRoleIngress || r.srv.remoteCalls != 2 {
		t.Fatalf("result %+v, remote calls %d (want the preflight and the join)", res, r.srv.remoteCalls)
	}
	env, _ := readEnvFile(r.paths.ClusterEnv)
	file := r.paths.orchestratorFilePath()
	for k, want := range map[string]string{
		"SB_CLUSTER_ORCHESTRATOR": "remote", "SB_GOSSIP_SECRET_KEY": dataPlaneKey, "SB_BOOTSTRAP_PEERS": "10.0.0.6:7001",
		"SB_CLUSTER_ORCHESTRATOR_FILE": file, "SB_NODE_ROLE": cluster.JoinRoleIngress,
	} {
		if env[k] != want {
			t.Fatalf("cluster.env %s = %q, want %q", k, env[k], want)
		}
	}
	got, err := config.ReadOrchestratorFile(file)
	if err != nil || !slices.Equal(got.Endpoints, r.srv.linkEndpoints) {
		t.Fatalf("orchestrator file = %+v, %v", got, err)
	}
	if cfg, err := loadWrittenConfig(t, r); err != nil || !cfg.OrchestratorRemote() || cfg.ClusterOrchestratorFile != file {
		t.Fatalf("sandboxd on what the join wrote: %v (remote %v, file %q)", err, cfg.OrchestratorRemote(), cfg.ClusterOrchestratorFile)
	}
	if !strings.Contains(r.out.String(), "waiting until the orchestrator sees node-a through a gateway") {
		t.Fatalf("output:\n%s", r.out.String())
	}
	assertKeptDataRing(t, r)

	// A re-run is a replay and changes nothing.
	before := readFile(t, r.paths.ClusterEnv)
	if res, err := r.run(t, o); err != nil || !res.Replay || readFile(t, r.paths.ClusterEnv) != before || r.host.restarts != 1 {
		t.Fatalf("re-run = %+v %v, restarts %d", res, err, r.host.restarts)
	}
}

// A worker whose settings already say remote: no flag needed, its own key
// and peers from sandboxd.env, and no orchestrator file.
func TestJoinRemoteWorkerFromSettings(t *testing.T) {
	r := remoteRig(t)
	f, _ := os.OpenFile(r.paths.EnvFile, os.O_APPEND|os.O_WRONLY, 0)
	_, _ = f.WriteString("SB_CLUSTER_ORCHESTRATOR=remote\nSB_GOSSIP_SECRET_KEY=" + dataPlaneKey + "\nSB_BOOTSTRAP_PEERS=10.0.0.6:7001\n")
	_ = f.Close()
	if _, err := r.run(t, JoinOptions{Token: r.srv.token(cluster.JoinRoleWorker)}); err != nil {
		t.Fatalf("remote worker join: %v\n%s", err, r.out.String())
	}
	env, _ := readEnvFile(r.paths.ClusterEnv)
	if env["SB_CLUSTER_ORCHESTRATOR"] != "remote" || env["SB_GOSSIP_SECRET_KEY"] != "" || env["SB_BOOTSTRAP_PEERS"] != "" || env["SB_CLUSTER_ORCHESTRATOR_FILE"] != "" {
		t.Fatalf("cluster.env = %v", env)
	}
	if exists(r.paths.orchestratorFilePath()) || r.srv.remoteCalls != 2 {
		t.Fatalf("a worker got an orchestrator file, or the join was not remote (%d)", r.srv.remoteCalls)
	}
	// sandboxd must start on what the join wrote (BYOC M1 review P2-W2).
	cfg, err := loadWrittenConfig(t, r)
	if err != nil {
		t.Fatalf("sandboxd would not start on what the join wrote: %v", err)
	}
	if !cfg.OrchestratorRemote() || !cfg.IsWorker() || len(cfg.BootstrapPeers) != 1 {
		t.Fatalf("loaded: remote %v, worker %v, peers %v", cfg.OrchestratorRemote(), cfg.IsWorker(), cfg.BootstrapPeers)
	}
	assertKeptDataRing(t, r)
	if cfg.KeyRing() != config.KeyRingData || cfg.CredentialKeyCustody != "wrapped" || cfg.CredentialEncryptionKey != "" {
		t.Fatalf("loaded ring %s, custody %s, plaintext key set %v", cfg.KeyRing(), cfg.CredentialKeyCustody, cfg.CredentialEncryptionKey != "")
	}
}

// A remote node with no wrapped data ring is stopped before the join, by
// token and by certificate, and nothing is written. The lab opt-out
// (SB_CLUSTER_INSECURE_CREDENTIALS=true) lets it through.
func TestJoinRemoteNeedsItsDataRing(t *testing.T) {
	noRing := func(r *joinRig) {
		env, _ := readEnvFile(r.paths.EnvFile)
		if err := os.Remove(env["SB_CREDENTIAL_ENCRYPTION_KEY_WRAPPED_PATH"]); err != nil {
			t.Fatal(err)
		}
	}
	notWrapped := func(r *joinRig) {
		f, _ := os.OpenFile(r.paths.EnvFile, os.O_APPEND|os.O_WRONLY, 0)
		_, _ = f.WriteString("SB_CREDENTIAL_KEY_CUSTODY=file\n")
		_ = f.Close()
	}
	// What sandboxd would refuse at boot stops the join before the token
	// is spent (Phase 4a review P3-1), not only a missing file.
	ring := func(body string, mode os.FileMode) func(*joinRig) {
		return func(r *joinRig) {
			env, _ := readEnvFile(r.paths.EnvFile)
			p := env["SB_CREDENTIAL_ENCRYPTION_KEY_WRAPPED_PATH"]
			mustWrite(t, p, body)
			if err := os.Chmod(p, mode); err != nil {
				t.Fatal(err)
			}
		}
	}
	dirRing := func(r *joinRig) {
		env, _ := readEnvFile(r.paths.EnvFile)
		p := env["SB_CREDENTIAL_ENCRYPTION_KEY_WRAPPED_PATH"]
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name  string
		setup func(*joinRig)
		want  string
	}{
		{"no wrapped file", noRing, "no wrapped data ring at"},
		{"custody not wrapped", notWrapped, "this node's key is not wrapped"},
		{"empty file", ring("", 0o600), "cannot be used"},
		{"not a ring", ring("garbage", 0o600), "not valid JSON"},
		{"others can read it", ring(testWrappedRing, 0o644), "mode 0644"},
		{"a directory", dirRing, "not a regular file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := remoteRig(t)
			tc.setup(r)
			// A worker with a peer (peersCheck), so only the ring is missing.
			peers := []string{"10.0.0.6:7001"}
			if _, err := r.run(t, JoinOptions{Token: r.srv.token(cluster.JoinRoleWorker), Remote: true, GossipKey: dataPlaneKey, Peers: peers}); !errors.Is(err, ErrPreflight) || !strings.Contains(r.out.String(), tc.want) {
				t.Fatalf("token join = %v\n%s", err, r.out.String())
			}
			if exists(r.paths.ClusterEnv) || r.srv.remoteCalls != 1 {
				t.Fatalf("a refused join wrote cluster.env or called join (%d calls)", r.srv.remoteCalls)
			}
			r.host.notRoot = true
			writeExternalCATLS(t, r, "pod-w1", cluster.JoinRoleWorker)
			if _, err := r.run(t, JoinOptions{ByCertificate: true, FilesOnly: true, Remote: true, GossipKey: dataPlaneKey, Peers: peers}); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("cert join = %v", err)
			}
			if exists(r.paths.ClusterEnv) {
				t.Fatal("a refused cert join wrote cluster.env")
			}
			f, _ := os.OpenFile(r.paths.EnvFile, os.O_APPEND|os.O_WRONLY, 0)
			_, _ = f.WriteString("SB_CLUSTER_INSECURE_CREDENTIALS=true\n")
			_ = f.Close()
			if _, err := r.run(t, JoinOptions{ByCertificate: true, FilesOnly: true, Remote: true, GossipKey: dataPlaneKey, Peers: peers}); err != nil {
				t.Fatalf("lab opt-out cert join = %v", err)
			}
		})
	}
}

// assertKeptDataRing: a remote join wrote no key of the orchestrator's
// (Phase 4a): no plaintext key file, no key setting in cluster.env, and the
// node's own wrapped data ring is untouched.
func assertKeptDataRing(t *testing.T, r *joinRig) {
	t.Helper()
	base, _ := readEnvFile(r.paths.EnvFile)
	env, _ := readEnvFile(r.paths.ClusterEnv)
	for _, k := range []string{"SB_CREDENTIAL_ENCRYPTION_KEY", "SB_CREDENTIAL_ENCRYPTION_KEY_PATH", "SB_CREDENTIAL_KEY_CUSTODY", "SB_CREDENTIAL_ENCRYPTION_KEY_WRAPPED_PATH"} {
		if v, ok := env[k]; ok {
			t.Fatalf("a remote join set %s=%q in cluster.env", k, v)
		}
	}
	if exists(base["SB_CREDENTIAL_ENCRYPTION_KEY_PATH"]) {
		t.Fatal("a remote join installed the orchestrator's key")
	}
	if readFile(t, base["SB_CREDENTIAL_ENCRYPTION_KEY_WRAPPED_PATH"]) != testWrappedRing {
		t.Fatal("a remote join replaced the node's wrapped data ring")
	}
}

// loadWrittenConfig runs sandboxd's own config.Load on the files the join
// wrote, as systemd hands them over: sandboxd.env, then cluster.env on
// top. The rig's fake restart cannot tell whether sandboxd would start.
func loadWrittenConfig(t *testing.T, r *joinRig) (config.Config, error) {
	t.Helper()
	for _, f := range []string{r.paths.EnvFile, r.paths.ClusterEnv} {
		env, err := readEnvFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range env {
			t.Setenv(k, v)
		}
	}
	return config.Load()
}

// The wait ends only when the orchestrator lists the node: a sandboxd that
// cannot reach it lists its own gossip, which always shows itself alive.
func TestJoinRemoteWaitsForTheOrchestrator(t *testing.T) {
	r := remoteRig(t)
	r.host.onRestart = func() { r.api.setMembers(localMember{NodeID: "node-a", Alive: true}) }
	_, err := r.run(t, JoinOptions{Token: r.srv.token(cluster.JoinRoleWorker), Remote: true, GossipKey: dataPlaneKey, Peers: []string{"10.0.0.6:7001"}, WaitTimeout: 100 * time.Millisecond})
	if err == nil || !strings.Contains(err.Error(), "the orchestrator does not list node-a yet") || !strings.Contains(err.Error(), "own gossip") {
		t.Fatalf("join with no orchestrator in view = %v", err)
	}
	// A flat join takes its own record as before.
	api := &localAPI{base: r.api.srv.URL}
	if m, err := api.waitForMember(context.Background(), "node-a", 100*time.Millisecond, false); err != nil || m.NodeID != "node-a" {
		t.Fatalf("flat wait = %+v, %v", m, err)
	}
	r.api.setMembers(localMember{NodeID: "orch-1", Role: "server", Alive: true})
	if _, err := api.waitForMember(context.Background(), "node-a", 50*time.Millisecond, true); err == nil || !strings.Contains(err.Error(), "not an alive member") {
		t.Fatalf("remote wait without self = %v", err)
	}
	for _, other := range []localMember{
		{NodeID: "orch-1", Role: "server", Alive: false}, // dead
		{NodeID: "w-2", Role: "worker", Alive: true},     // not an orchestrator node
		{NodeID: "old-1", Alive: true},                   // no role named
	} {
		r.api.setMembers(localMember{NodeID: "node-a", Alive: true}, other)
		if _, err := api.waitForMember(context.Background(), "node-a", 50*time.Millisecond, true); err == nil {
			t.Fatalf("%+v counted as an orchestrator node", other)
		}
	}
}

func TestJoinRemoteRefusals(t *testing.T) {
	for _, tc := range []struct {
		name    string
		o       JoinOptions
		role    string
		setup   func(*joinRig)
		wantErr string
		wantOut string
	}{
		{name: "remote flags on a flat join", o: JoinOptions{GossipKey: dataPlaneKey}, role: cluster.JoinRoleWorker,
			wantErr: "are for --remote joins"},
		{name: "peers on a flat join", o: JoinOptions{Peers: []string{"10.0.0.6:7001"}}, role: cluster.JoinRoleWorker,
			wantErr: "are for --remote joins"},
		{name: "a bad gossip key", o: JoinOptions{Remote: true, GossipKey: "not-base64"}, role: cluster.JoinRoleWorker,
			wantErr: "gossip"},
		{name: "a bad peer", o: JoinOptions{Remote: true, GossipKey: dataPlaneKey, Peers: []string{"10.0.0.6"}}, role: cluster.JoinRoleWorker,
			wantErr: "--peers wants host:port"},
		{name: "no gossip key anywhere", o: JoinOptions{Remote: true}, role: cluster.JoinRoleWorker,
			wantErr: ErrPreflight.Error(), wantOut: "openssl rand -base64 32"},
		// A remote worker finds its gateways through gossip alone, so with
		// no peer it would start and never reach the cell (review r2).
		{name: "a worker with no peers", o: JoinOptions{Remote: true, GossipKey: dataPlaneKey}, role: cluster.JoinRoleWorker,
			wantErr: ErrPreflight.Error(), wantOut: "give --peers"},
		{name: "a gateway with no endpoints and no file", o: JoinOptions{Remote: true, GossipKey: dataPlaneKey}, role: cluster.JoinRoleIngress,
			setup: func(r *joinRig) { r.srv.linkEndpoints = nil }, wantErr: "no SB_CLUSTER_ORCHESTRATOR_FILE"},
		{name: "bad endpoints in the answer", o: JoinOptions{Remote: true, GossipKey: dataPlaneKey}, role: cluster.JoinRoleIngress,
			setup: func(r *joinRig) { r.srv.linkEndpoints = []string{"no-port"} }, wantErr: "the link endpoints in the join answer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := remoteRig(t)
			if tc.setup != nil {
				tc.setup(r)
			}
			tc.o.Token = r.srv.token(tc.role)
			_, err := r.run(t, tc.o)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q\n%s", err, tc.wantErr, r.out.String())
			}
			if tc.wantOut != "" && !strings.Contains(r.out.String(), tc.wantOut) {
				t.Fatalf("output:\n%s", r.out.String())
			}
			if exists(r.paths.orchestratorFilePath()) {
				t.Fatal("a refused join left an orchestrator file")
			}
		})
	}
}

// A gateway that already has an orchestrator file keeps it.
func TestJoinRemoteGatewayKeepsItsFile(t *testing.T) {
	r := remoteRig(t)
	own := filepath.Join(filepath.Dir(r.paths.EnvFile), "mine.json")
	mustWrite(t, own, `{"endpoints":["mine.example:443"]}`)
	f, _ := os.OpenFile(r.paths.EnvFile, os.O_APPEND|os.O_WRONLY, 0)
	_, _ = f.WriteString("SB_CLUSTER_ORCHESTRATOR_FILE=" + own + "\n")
	_ = f.Close()
	if _, err := r.run(t, JoinOptions{Token: r.srv.token(cluster.JoinRoleIngress), Remote: true, GossipKey: dataPlaneKey}); err != nil {
		t.Fatalf("join: %v\n%s", err, r.out.String())
	}
	env, _ := readEnvFile(r.paths.ClusterEnv)
	if env["SB_CLUSTER_ORCHESTRATOR_FILE"] != "" || exists(r.paths.orchestratorFilePath()) || !strings.Contains(readFile(t, own), "mine.example") {
		t.Fatalf("the join replaced the gateway's own file: %v", env)
	}
}

func TestJoinRemoteByCertificate(t *testing.T) {
	r := remoteRig(t)
	r.host.notRoot = true
	writeExternalCATLS(t, r, "pod-g1", cluster.JoinRoleIngress)
	if _, err := r.run(t, JoinOptions{ByCertificate: true, FilesOnly: true, Remote: true}); err == nil || !strings.Contains(err.Error(), "openssl rand") {
		t.Fatalf("remote cert join with no gossip key = %v", err)
	}
	if _, err := r.run(t, JoinOptions{ByCertificate: true, FilesOnly: true, Remote: true, GossipKey: dataPlaneKey}); err != nil {
		t.Fatalf("remote cert join: %v\n%s", err, r.out.String())
	}
	env, _ := readEnvFile(r.paths.ClusterEnv)
	if env["SB_CLUSTER_ORCHESTRATOR"] != "remote" || env["SB_GOSSIP_SECRET_KEY"] != dataPlaneKey || env["SB_CLUSTER_ORCHESTRATOR_FILE"] != r.paths.orchestratorFilePath() || r.srv.remoteCalls != 1 {
		t.Fatalf("cluster.env = %v, remote calls %d", env, r.srv.remoteCalls)
	}
	assertKeptDataRing(t, r)
}

// A worker token joined as worker,ingress makes a gateway too, which may
// be its data plane's first node: no peers needed.
func TestJoinRemoteHybridGatewayNeedsNoPeers(t *testing.T) {
	r := remoteRig(t)
	if _, err := r.run(t, JoinOptions{Token: r.srv.token(cluster.JoinRoleWorker), Remote: true, GossipKey: dataPlaneKey, Address: AddressOptions{NodeRole: "worker,ingress"}}); err != nil {
		t.Fatalf("remote worker,ingress join with no peers: %v\n%s", err, r.out.String())
	}
	if !strings.Contains(r.out.String(), "a gateway may be its data plane's first node") {
		t.Fatalf("output:\n%s", r.out.String())
	}
}

// A remote worker's cert join needs peers too: it finds its gateways
// through gossip alone (BYOC M1 review r2).
func TestJoinRemoteWorkerByCertificateNeedsPeers(t *testing.T) {
	r := remoteRig(t)
	r.host.notRoot = true
	writeExternalCATLS(t, r, "pod-w1", cluster.JoinRoleWorker)
	if _, err := r.run(t, JoinOptions{ByCertificate: true, FilesOnly: true, Remote: true, GossipKey: dataPlaneKey}); err == nil || !strings.Contains(err.Error(), "give --peers") || r.srv.remoteCalls != 0 {
		t.Fatalf("remote worker cert join with no peers = %v (remote calls %d)", err, r.srv.remoteCalls)
	}
	if _, err := r.run(t, JoinOptions{ByCertificate: true, FilesOnly: true, Remote: true, GossipKey: dataPlaneKey, Peers: []string{"10.0.0.6:7001"}}); err != nil {
		t.Fatalf("remote worker cert join with peers: %v", err)
	}
}

func TestPreflightRemote(t *testing.T) {
	r := remoteRig(t)
	pf := &Preflighter{Paths: r.paths, Host: r.host, Version: "v9.9.9"}
	rep, err := pf.Run(context.Background(), PreflightOptions{JoinURL: r.srv.url, Token: r.srv.token(cluster.JoinRoleIngress), Remote: true})
	if err != nil {
		t.Fatal(err)
	}
	checks := map[string]Check{}
	for _, c := range rep.Checks {
		checks[c.Name] = c
	}
	if c := checks["dial-back"]; c.Status != StatusOK || !strings.Contains(c.Detail, "not needed") {
		t.Fatalf("dial-back check = %+v", c)
	}
	if c := checks["gossip key"]; c.Status != StatusFail {
		t.Fatalf("gossip key check with no key = %+v", c)
	}
	if c := checks["data ring"]; c.Status != StatusOK || !strings.Contains(c.Detail, "wrapped by awskms") {
		t.Fatalf("data ring check = %+v", c)
	}
	if c := checks["role pins"]; c.Status != StatusOK || !strings.Contains(c.Detail, "a lab on one machine only") {
		t.Fatalf("role pins check with the lab switch = %+v", c)
	}
	if c := checks["local ports"]; !strings.Contains(c.Detail, "7004") {
		t.Fatalf("a gateway's local ports leave out the entry: %+v", c)
	}
	if r.srv.remoteCalls != 1 {
		t.Fatalf("remote calls = %d", r.srv.remoteCalls)
	}
	// No switch and no pins: the preflight says so before any join.
	setRolePinsEnv(t, r, "", "")
	if rep, err = pf.Run(context.Background(), PreflightOptions{JoinURL: r.srv.url, Token: r.srv.token(cluster.JoinRoleIngress), Remote: true}); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range rep.Checks {
		if c.Name == "role pins" {
			found = true
			if c.Status != StatusFail || c.Detail != config.RemoteNeedsRolePinsMessage {
				t.Fatalf("role pins check with no pins = %+v", c)
			}
		}
	}
	if !found || rep.OK() {
		t.Fatalf("preflight with no pins: role pins checked %v, ok %v", found, rep.OK())
	}
}

func TestRemotePorts(t *testing.T) {
	names := func(ps []portSpec) []int {
		var out []int
		for _, p := range ps {
			out = append(out, p.port)
		}
		return out
	}
	env := nodeEnv{merged: map[string]string{}}
	if got := names(remotePorts(cluster.JoinRoleWorker, env)); !slices.Equal(got, []int{7001, 7002}) {
		t.Fatalf("worker ports = %v", got)
	}
	if got := names(remotePorts(cluster.JoinRoleIngress, env)); !slices.Equal(got, []int{7001, 7002, 7004}) {
		t.Fatalf("gateway ports = %v", got)
	}
	env.merged["SB_CLUSTER_LINK_ENTRY_LISTEN"] = "0.0.0.0:7104"
	if got := names(remotePorts("ingress,worker", env)); !slices.Equal(got, []int{7001, 7002, 7104}) {
		t.Fatalf("gateway ports with its own entry = %v", got)
	}
	env.merged["SB_CLUSTER_LINK_ENTRY_LISTEN"] = "bad"
	if got := names(remotePorts(cluster.JoinRoleIngress, env)); !slices.Equal(got, []int{7001, 7002}) {
		t.Fatalf("gateway ports with a bad entry = %v", got)
	}
}

// setRolePinsEnv rewrites the rig's sandboxd.env with the lab switch and
// the pins file as given (empty: left out).
// appendEnv adds one line to sandboxd.env.
func appendEnv(t *testing.T, r *joinRig, line string) {
	t.Helper()
	raw, err := os.ReadFile(r.paths.EnvFile)
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, r.paths.EnvFile, strings.TrimRight(string(raw), "\n")+"\n"+line+"\n")
}

func setRolePinsEnv(t *testing.T, r *joinRig, labSwitch, pinsFile string) {
	t.Helper()
	raw, err := os.ReadFile(r.paths.EnvFile)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if !strings.HasPrefix(line, "SB_CLUSTER_INSECURE_NO_ROLE_PINS=") && !strings.HasPrefix(line, "SB_CLUSTER_CA_PINS_FILE=") && !strings.HasPrefix(line, "SB_CLUSTER_EXTERNAL_CA=") {
			out = append(out, line)
		}
	}
	if labSwitch != "" {
		out = append(out, "SB_CLUSTER_INSECURE_NO_ROLE_PINS="+labSwitch)
	}
	if pinsFile != "" {
		out = append(out, "SB_CLUSTER_CA_PINS_FILE="+pinsFile)
	}
	mustWrite(t, r.paths.EnvFile, strings.Join(out, "\n")+"\n")
}

// A remote node starts only with role pins or the lab switch
// (config.checkRemoteRolePins), so the join stops one it would leave
// unable to start, before the token is spent and with nothing written. A
// token join never has pins: the cell that signs it holds the CA.
func TestJoinRemoteNeedsRolePins(t *testing.T) {
	peers := []string{"10.0.0.6:7001"}
	r := remoteRig(t)
	setRolePinsEnv(t, r, "", "")
	if _, err := r.run(t, JoinOptions{Token: r.srv.token(cluster.JoinRoleWorker), Remote: true, GossipKey: dataPlaneKey, Peers: peers}); !errors.Is(err, ErrPreflight) ||
		!strings.Contains(r.out.String(), config.RemoteNeedsRolePinsMessage) {
		t.Fatalf("token join with no pins = %v\n%s", err, r.out.String())
	}
	if exists(r.paths.ClusterEnv) || r.srv.remoteCalls != 1 {
		t.Fatalf("a refused join wrote cluster.env or called join (%d calls)", r.srv.remoteCalls)
	}
	// A token join is never pinned, even with an external CA and a pins
	// file in sandboxd.env: the orchestrator signs its certificate.
	setRolePinsEnv(t, r, "", "/etc/sandboxd/ca-pins.json")
	appendEnv(t, r, "SB_CLUSTER_EXTERNAL_CA=true")
	if _, err := r.run(t, JoinOptions{Token: r.srv.token(cluster.JoinRoleWorker), Remote: true, GossipKey: dataPlaneKey, Peers: peers}); !errors.Is(err, ErrPreflight) ||
		!strings.Contains(r.out.String(), "Join by certificate from your own CA") {
		t.Fatalf("token join with an external CA and pins = %v\n%s", err, r.out.String())
	}
	if exists(r.paths.ClusterEnv) || r.srv.remoteCalls != 2 {
		t.Fatalf("a refused join wrote cluster.env or called join (%d calls)", r.srv.remoteCalls)
	}
	setRolePinsEnv(t, r, "", "")
	r.host.notRoot = true
	writeExternalCATLS(t, r, "pod-w1", cluster.JoinRoleWorker)
	certJoin := func() error {
		_, err := r.run(t, JoinOptions{ByCertificate: true, FilesOnly: true, Remote: true, GossipKey: dataPlaneKey, Peers: peers})
		return err
	}
	if err := certJoin(); err == nil || !strings.Contains(err.Error(), config.RemoteNeedsRolePinsMessage) {
		t.Fatalf("cert join with no pins file = %v", err)
	}
	// A cert join writes SB_CLUSTER_EXTERNAL_CA itself, so a pins file is
	// enough for this check; the join then reads the file (here missing).
	missing := filepath.Join(t.TempDir(), "ca-pins.json")
	setRolePinsEnv(t, r, "", missing)
	if err := certJoin(); err == nil || strings.Contains(err.Error(), config.RemoteNeedsRolePinsMessage) || !strings.Contains(err.Error(), "SB_CLUSTER_CA_PINS_FILE: ") {
		t.Fatalf("cert join with a pins file = %v, want past the role-pins check to the file read", err)
	}
	setRolePinsEnv(t, r, "true", "/etc/sandboxd/ca-pins.json")
	if err := certJoin(); err == nil || !strings.Contains(err.Error(), "are both set: use one") {
		t.Fatalf("cert join with pins and the lab switch = %v", err)
	}
	if exists(r.paths.ClusterEnv) {
		t.Fatal("a refused cert join wrote cluster.env")
	}
	setRolePinsEnv(t, r, "true", "")
	if err := certJoin(); err != nil {
		t.Fatalf("cert join with the lab switch = %v", err)
	}
}

// rolePinsCheck by case: a certificate join is in external-CA mode, so it
// needs only the pins file; a token join needs SB_CLUSTER_EXTERNAL_CA too,
// which it never has. Booleans read as sandboxd reads them.
func TestRolePinsCheck(t *testing.T) {
	const pins = "/etc/sandboxd/ca-pins.json"
	for _, tc := range []struct {
		name   string
		env    map[string]string
		byCert bool
		ok     bool
		detail string
	}{
		{"token join, nothing", nil, false, false, config.RemoteNeedsRolePinsMessage},
		{"token join, a pins file and its own CA", map[string]string{"SB_CLUSTER_CA_PINS_FILE": pins}, false, false, "a join with a token is never pinned"},
		// The orchestrator signs a token join's certificate: never pinned.
		{"token join, an external CA and a pins file", map[string]string{"SB_CLUSTER_EXTERNAL_CA": "TRUE", "SB_CLUSTER_CA_PINS_FILE": pins}, false, false, "Join by certificate from your own CA"},
		{"token join, an external CA alone", map[string]string{"SB_CLUSTER_EXTERNAL_CA": "true"}, false, false, "a join with a token is never pinned"},
		{"a bad lab switch", map[string]string{"SB_CLUSTER_INSECURE_NO_ROLE_PINS": "yes"}, true, false, `SB_CLUSTER_INSECURE_NO_ROLE_PINS must be true or false, got "yes"`},
		{"cert join, a pins file", map[string]string{"SB_CLUSTER_CA_PINS_FILE": pins}, true, true, "pinned, from " + pins},
		{"cert join, no pins file", nil, true, false, config.RemoteNeedsRolePinsMessage},
		{"the lab switch", map[string]string{"SB_CLUSTER_INSECURE_NO_ROLE_PINS": "1"}, false, true, "a lab on one machine only"},
		{"the lab switch off", map[string]string{"SB_CLUSTER_INSECURE_NO_ROLE_PINS": "false"}, true, false, config.RemoteNeedsRolePinsMessage},
		{"the lab switch and pins", map[string]string{"SB_CLUSTER_INSECURE_NO_ROLE_PINS": "true", "SB_CLUSTER_CA_PINS_FILE": pins}, true, false, "are both set"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := rolePinsCheck(nodeEnv{merged: tc.env}, tc.byCert)
			if (c.Status == StatusOK) != tc.ok || !strings.Contains(c.Detail, tc.detail) || (!tc.ok && c.Fix == "") {
				t.Fatalf("= %+v, want ok %v and %q", c, tc.ok, tc.detail)
			}
		})
	}
}
