package nodeops

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/raftlogdir"
)

// survivor is a server node with a Raft log, stopped.
func survivor(t *testing.T, env string) node {
	t.Helper()
	n := newNode(t, "SB_NODE_ID=server-1\nSB_RAFT_ADVERTISE_ADDR=10.0.0.5:7000\n"+env)
	makeDB(t, filepath.Join(n.lib, "state.db"), "x")
	write(t, filepath.Join(n.lib, "raft", "raft-stable.bolt"), "stable")
	return n
}

func recoverQuorum(t *testing.T, n node, o QuorumOptions) (QuorumResult, string, error) {
	t.Helper()
	var out bytes.Buffer
	o.ConfigDir, o.Out = n.etc, &out
	if o.Host == nil {
		o.Host = &fakeHost{}
	}
	o.hostname = func() (string, error) { return "server-1.example", nil }
	if o.now == nil {
		o.now = func() time.Time { return time.Unix(1762500000, 0) }
	}
	o.poll = time.Millisecond
	res, err := RecoverQuorum(context.Background(), o)
	return res, out.String(), err
}

// peers.json is byte for byte what raft-lost-quorum-recover.sh wrote, and
// what internal/cluster/raft_recovery.go reads: this node, as the only
// voter. The node is backed up first.
func TestRecoverQuorumWritesPeersJSON(t *testing.T) {
	n := survivor(t, "")
	res, out, err := recoverQuorum(t, n, QuorumOptions{})
	if err != nil {
		t.Fatalf("recover-quorum: %v\n%s", err, out)
	}
	const want = `[
  {
    "id": "server-1",
    "address": "10.0.0.5:7000",
    "non_voter": false,
    "suffrage": "Voter"
  }
]
`
	peers := filepath.Join(n.lib, "raft", "peers.json")
	if got := read(t, peers); got != want {
		t.Fatalf("peers.json:\n%s\nwant:\n%s", got, want)
	}
	if st, _ := os.Stat(peers); st.Mode().Perm() != 0o600 {
		t.Errorf("peers.json mode %v", st.Mode())
	}
	wantBackup := filepath.Join(n.lib, "backups", "pre-recover-quorum-server-1.example-20251107T072000Z.tar.gz")
	if res.Backup != wantBackup || !exists(wantBackup) || res.PeersFile != peers {
		t.Fatalf("result %+v, want the backup at %s", res, wantBackup)
	}
	files, _ := readArchive(t, wantBackup)
	if files[archiveRaft+"/raft-stable.bolt"] != "stable" {
		t.Error("the backup lacks the Raft log")
	}
	for _, s := range []string{"start sandboxd on this node only", "recover-quorum --rejoin --start"} {
		if !strings.Contains(out, s) {
			t.Errorf("output lacks %q:\n%s", s, out)
		}
	}

	// Again: refused without --force, rewritten with it.
	if _, _, err := recoverQuorum(t, n, QuorumOptions{NoBackup: true}); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("second run: %v", err)
	}
	if _, _, err := recoverQuorum(t, n, QuorumOptions{NoBackup: true, Force: true, RaftAddress: "server-1.internal:7000"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read(t, peers), `"address": "server-1.internal:7000"`) {
		t.Fatalf("--force did not rewrite peers.json:\n%s", read(t, peers))
	}
}

func TestRecoverQuorumBackupChoices(t *testing.T) {
	n := survivor(t, "")
	custom := filepath.Join(t.TempDir(), "pre.tgz")
	res, _, err := recoverQuorum(t, n, QuorumOptions{BackupOutput: custom})
	if err != nil || res.Backup != custom || !exists(custom) {
		t.Fatalf("res %+v err %v", res, err)
	}
	n = survivor(t, "")
	res, _, err = recoverQuorum(t, n, QuorumOptions{NoBackup: true})
	if err != nil || res.Backup != "" || exists(filepath.Join(n.lib, "backups")) {
		t.Fatalf("--no-backup: res %+v err %v", res, err)
	}
	// A backup that fails stops the recovery before peers.json.
	n = newNode(t, "SB_NODE_ID=server-1\nSB_RAFT_ADVERTISE_ADDR=10.0.0.5:7000\n")
	write(t, filepath.Join(n.lib, "raft", "raft-stable.bolt"), "stable")
	write(t, filepath.Join(n.lib, "state.db"), "not a database")
	if _, _, err := recoverQuorum(t, n, QuorumOptions{}); err == nil || !strings.Contains(err.Error(), "--no-backup") {
		t.Fatalf("err = %v", err)
	}
	if exists(filepath.Join(n.lib, "raft", "peers.json")) {
		t.Fatal("peers.json written after a failed backup")
	}
}

func TestRecoverQuorumRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		env    string
		o      QuorumOptions
		host   *fakeHost
		noRaft bool
		usage  bool
		want   string
	}{
		"a worker":             {env: "SB_NODE_ROLE=worker\n", want: `role is "worker"`},
		"no address":           {env: "SB_RAFT_ADVERTISE_ADDR=\n", usage: true, want: "--raft-address are required"},
		"a bad node id":        {o: QuorumOptions{NodeID: "-x", RaftAddress: "10.0.0.5:7000"}, env: "SB_NODE_ID=\n", usage: true, want: "is not a node ID"},
		"another node":         {o: QuorumOptions{NodeID: "server-2"}, usage: true, want: "is not this node"},
		"a bind address":       {o: QuorumOptions{RaftAddress: "0.0.0.0:7000"}, usage: true, want: "bind address"},
		"no port":              {o: QuorumOptions{RaftAddress: "10.0.0.5"}, usage: true, want: "--raft-address"},
		"a bad port":           {o: QuorumOptions{RaftAddress: "10.0.0.5:0"}, usage: true, want: "no valid port"},
		"no host":              {o: QuorumOptions{RaftAddress: ":7000"}, usage: true, want: "no host"},
		"no raft data":         {noRaft: true, want: "no Raft data"},
		"sandboxd running":     {host: &fakeHost{active: true}, want: "stop sandboxd on every surviving server first (sudo systemctl disable --now sandboxd-healthcheck.timer && sudo systemctl stop sandboxd-healthcheck.service && sudo systemctl disable --now sandboxd && sudo systemctl reset-failed sandboxd; then systemctl is-active sandboxd sandboxd-healthcheck.timer must print inactive twice)"},
		"unreadable env files": {env: "\x00", want: ""},
	} {
		t.Run(name, func(t *testing.T) {
			n := survivor(t, tc.env)
			if tc.noRaft {
				if err := os.RemoveAll(filepath.Join(n.lib, "raft")); err != nil {
					t.Fatal(err)
				}
			}
			if name == "unreadable env files" {
				if err := os.Mkdir(filepath.Join(n.etc, "cluster.env"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if tc.host != nil {
				tc.o.Host = tc.host
			}
			_, _, err := recoverQuorum(t, n, tc.o)
			if err == nil || !strings.Contains(err.Error(), tc.want) || errors.Is(err, ErrUsage) != tc.usage {
				t.Fatalf("err = %v, want %q (usage %v)", err, tc.want, tc.usage)
			}
			if exists(filepath.Join(n.lib, "raft", "peers.json")) {
				t.Fatal("peers.json written by a refused run")
			}
		})
	}
}

// --start starts sandboxd and waits until it renamed peers.json (applied)
// and answers /health.
func TestRecoverQuorumStart(t *testing.T) {
	n := survivor(t, "")
	raft := filepath.Join(n.lib, "raft")
	now := time.Unix(1762500000, 0)
	h := &fakeHost{healthFails: 1}
	h.onStart = func() {
		// sandboxd's Raft setup applies the file at boot.
		_ = os.Rename(filepath.Join(raft, "peers.json"), filepath.Join(raft, fmt.Sprintf("peers.json.applied.%d", now.Unix())))
	}
	// An older applied file from a past recovery is not this one.
	write(t, filepath.Join(raft, "peers.json.applied.100"), "old")
	res, out, err := recoverQuorum(t, n, QuorumOptions{NoBackup: true, Start: true, Host: h, now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("recover-quorum --start: %v\n%s", err, out)
	}
	if filepath.Base(res.Applied) != fmt.Sprintf("peers.json.applied.%d", now.Unix()) || !strings.Contains(out, "recovery applied") {
		t.Fatalf("applied %q\n%s", res.Applied, out)
	}

	// sandboxd comes up but never applies the file.
	n = survivor(t, "")
	h = &fakeHost{}
	if _, _, err := recoverQuorum(t, n, QuorumOptions{NoBackup: true, Start: true, Host: h, Timeout: 20 * time.Millisecond}); err == nil || !strings.Contains(err.Error(), "did not apply") {
		t.Fatalf("err = %v", err)
	}
	// sandboxd refuses to start: this server's release is below the
	// cluster's active version. The error says so at the first failed
	// ask, not at the deadline, and keeps the reason it did not answer.
	n = survivor(t, "")
	h = &fakeHost{refuses: true, healthFails: -1}
	start := time.Now()
	_, _, err = recoverQuorum(t, n, QuorumOptions{NoBackup: true, Start: true, Host: h, Timeout: 5 * time.Second})
	if err == nil || !strings.Contains(err.Error(), "sandboxd refused to start (exit status 78): this server's release is below the cluster's active version") ||
		!strings.Contains(err.Error(), "It left its Raft files and peers.json as they were") ||
		!strings.Contains(err.Error(), "did not answer http://127.0.0.1:21212/health: connection refused") {
		t.Fatalf("err = %v", err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("the refusal took %s: it waited for the deadline", took)
	}
	// sandboxd starts and never answers, for another reason.
	n = survivor(t, "")
	h = &fakeHost{healthFails: -1}
	if _, _, err := recoverQuorum(t, n, QuorumOptions{NoBackup: true, Start: true, Host: h, Timeout: 20 * time.Millisecond}); err == nil || !strings.Contains(err.Error(), "did not answer") || strings.Contains(err.Error(), "refused to start") {
		t.Fatalf("err = %v", err)
	}
	// sandboxd never comes up.
	n = survivor(t, "")
	h = &fakeHost{startErr: errors.New("unit failed")}
	if _, _, err := recoverQuorum(t, n, QuorumOptions{NoBackup: true, Start: true, Host: h}); err == nil || !strings.Contains(err.Error(), "unit failed") {
		t.Fatalf("err = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := waitApplied(ctx, t.TempDir(), time.Now(), time.Minute, time.Millisecond); !errors.Is(err, context.Canceled) {
		t.Fatalf("waitApplied after cancel = %v", err)
	}
	if _, err := startAndWait(ctx, &fakeHost{healthFails: -1}, &bytes.Buffer{}, "u", time.Minute, time.Millisecond); !errors.Is(err, context.Canceled) {
		t.Fatalf("startAndWait after cancel = %v", err)
	}
}

// --rejoin, on a lost server: its stale Raft directory is kept aside, so
// it comes back as a new voter. The seed's bootstrap flag would make it
// start a cluster of its own, so that is refused.
func TestRecoverQuorumRejoin(t *testing.T) {
	now := time.Unix(1762500000, 0)
	t.Run("moves the old log aside and starts", func(t *testing.T) {
		n := survivor(t, "")
		h := &fakeHost{}
		res, out, err := recoverQuorum(t, n, QuorumOptions{Rejoin: true, Start: true, Host: h, now: func() time.Time { return now }})
		if err != nil {
			t.Fatalf("rejoin: %v\n%s", err, out)
		}
		want := filepath.Join(n.lib, "raft.pre-rejoin.1762500000")
		if res.MovedAside != want || read(t, filepath.Join(want, "raft-stable.bolt")) != "stable" || exists(filepath.Join(n.lib, "raft")) {
			t.Fatalf("moved aside %q\n%s", res.MovedAside, out)
		}
		if !h.called("start") {
			t.Fatal("not started")
		}
		// Twice in one second: the second gets its own name.
		write(t, filepath.Join(n.lib, "raft", "raft-stable.bolt"), "new")
		res, _, err = recoverQuorum(t, n, QuorumOptions{Rejoin: true, now: func() time.Time { return now }})
		if err != nil || res.MovedAside != want+".1" {
			t.Fatalf("second rejoin %+v %v", res, err)
		}
	})
	t.Run("nothing to move", func(t *testing.T) {
		n := survivor(t, "")
		if err := os.RemoveAll(filepath.Join(n.lib, "raft")); err != nil {
			t.Fatal(err)
		}
		_, out, err := recoverQuorum(t, n, QuorumOptions{Rejoin: true})
		if err != nil || !strings.Contains(out, "nothing to move aside") || !strings.Contains(out, "start sandboxd: it rejoins") {
			t.Fatalf("err %v\n%s", err, out)
		}
	})
	t.Run("an empty directory is moved", func(t *testing.T) {
		n := survivor(t, "")
		if err := os.RemoveAll(filepath.Join(n.lib, "raft", "raft-stable.bolt")); err != nil {
			t.Fatal(err)
		}
		if res, _, err := recoverQuorum(t, n, QuorumOptions{Rejoin: true}); err != nil || res.MovedAside == "" {
			t.Fatalf("res %+v err %v", res, err)
		}
	})
	const seed = "SB_CLUSTER_BOOTSTRAP=true\n"
	for name, tc := range map[string]struct {
		env      string
		local    string // local.env, when set
		localDir bool   // local.env is a folder: it cannot be read
		o        QuorumOptions
		host     Host
		notRaft  bool
		want     string
		never    string // not in the error
	}{
		"the seed":    {env: seed, want: "this is the seed server (SB_CLUSTER_BOOTSTRAP=true in "},
		"the seed, 1": {env: "SB_CLUSTER_BOOTSTRAP=1\n", want: "this is the seed server"},
		// #2469: the old hint (turn the flag off) left a server that does
		// not start; the refusal now names the issue and the runbook's way.
		"the seed: why": {env: seed, want: "without --peers it cannot rejoin a cell another server leads (#2469)"},
		// A machine recovers the newest server, so the seed only when it
		// is the newest; once another leads, the seed joins again.
		"the seed: what": {env: seed, want: `If no server leads yet and this server has the newest Raft state, recover on this server instead (lost-quorum-recovery.md, "Pick the Recovery Node")`},
		"the seed: when": {env: seed, want: "If another server already leads, do not recover here: that makes a second cell"},
		"the seed: then": {env: seed, want: `Run this again with --peers and the leading server's gossip address (host:7001), which its recover-quorum printed; this server then keeps its disk. Or join this server again (lost-quorum-recovery.md, "Rejoin Other Nodes": aerolvm delete node, sandboxd reset --yes, a new server join line), before any other server rejoins`, never: "maintenance mode"},
		// Until its reset the seed keeps its old Raft log; started, it can
		// win its old majority from a server mid-rejoin, whose empty
		// configuration grants any vote.
		"the seed: keep it down": {env: seed, want: "Keep sandboxd and its health timer stopped and disabled on this server until it rejoins or is reset (sudo systemctl disable --now sandboxd-healthcheck.timer && sudo systemctl stop sandboxd-healthcheck.service && sudo systemctl disable --now sandboxd && sudo systemctl reset-failed sandboxd; then systemctl is-active sandboxd sandboxd-healthcheck.timer must print inactive twice): started on its old Raft log, it can win its old majority from servers that are rejoining"},
		// install.sh's sandboxd-healthcheck resets and starts a failed
		// unit every 30 s, disabled or not; the join line's installer
		// enables both again.
		"the seed: the health timer": {env: seed, want: "The health timer starts a failed sandboxd again within 30 seconds, and neither stop nor disable prevents that. The join line turns both back on, as does the systemctl enable after a rejoin"},
		// A timer off for a while comes back with no next run (systemd 255);
		// one run of the service by hand starts its cycle again.
		"the seed: after its join line": {env: seed, want: "after either, run sudo systemctl start sandboxd-healthcheck.service, and check that systemctl list-timers sandboxd-healthcheck.timer shows a NEXT time"},
		// In a pod the seed rejoins with --peers (#2469). Until then it
		// waits in maintenance mode, which also stops the operator making
		// the new servers that could vote its old log in.
		"the seed in a pod: what": {env: seed, host: maintenancePod(t), want: `If no server leads yet, recover on this server instead (kubernetes.md, "Recover from lost servers")`, never: "sandboxd reset"},
		"the seed in a pod: when": {env: seed, host: maintenancePod(t), want: "If another server already leads, do not recover here: that makes a second cell. Run this again with --peers and the leading server's gossip address, which its recover-quorum printed (for example --peers <cluster>-server-1.<cluster>-servers.<namespace>.svc:7001)"},
		"the seed in a pod: then": {env: seed, host: maintenancePod(t), want: "Until then leave this server in maintenance mode; the operator replaces no lost server until it leaves", never: "lost-quorum-recovery.md"},
		"the seed in a pod: why":  {env: seed, host: maintenancePod(t), want: "Out of maintenance mode sandboxd starts on its old Raft log, and a new server can vote it in as a second leader", never: "systemctl"},
		// local.env is loaded last; a seed flag there is still the seed.
		"the seed flag in local.env":       {local: seed, want: "this is the seed server"},
		"--peers that are not host:port":   {env: seed, o: QuorumOptions{Peers: "server-1"}, want: `--peers: "server-1" is not host:port`},
		"--peers with no port":             {env: seed, o: QuorumOptions{Peers: "server-1:"}, want: "the port must be a number from 1 to 65535"},
		"--peers with a shell word":        {env: seed, o: QuorumOptions{Peers: "$(reboot):7001"}, want: `is not a host name or an IP address`},
		"--peers naming only itself":       {env: seed + "SB_GOSSIP_ADVERTISE_ADDR=server-0.servers.ns.svc:7001\n", o: QuorumOptions{Peers: "SERVER-0.servers.ns.svc:7001"}, want: "is this server itself"},
		"--peers, but local.env sets them": {env: seed, local: "SB_BOOTSTRAP_PEERS=10.0.0.9:7001\n", o: QuorumOptions{Peers: "server-1.servers.ns.svc:7001"}, want: "local.env sets SB_BOOTSTRAP_PEERS, and sandboxd loads it after cluster.env"},
		"an unreadable local.env":          {env: seed, localDir: true, o: QuorumOptions{Peers: "server-1.servers.ns.svc:7001"}, want: "local.env"},
		"--peers, but sandboxd runs":       {env: seed, host: &fakeHost{active: true}, o: QuorumOptions{Peers: "server-1.servers.ns.svc:7001"}, want: "sandboxd is running here"},
		"running":                          {host: &fakeHost{active: true}, want: "sandboxd is running here; stop it first (sudo systemctl disable --now sandboxd-healthcheck.timer && sudo systemctl stop sandboxd-healthcheck.service && sudo systemctl disable --now sandboxd && sudo systemctl reset-failed sandboxd; then systemctl is-active sandboxd sandboxd-healthcheck.timer must print inactive twice)"},
		"a worker":                         {env: "SB_NODE_ROLE=worker\n", want: "only a server"},
		"not a raft dir":                   {notRaft: true, want: "holds no Raft data"},
		"a failing start":                  {host: &fakeHost{startErr: errors.New("unit failed")}, o: QuorumOptions{Start: true}, want: "unit failed"},
	} {
		t.Run(name, func(t *testing.T) {
			n := survivor(t, tc.env)
			if tc.local != "" {
				write(t, filepath.Join(n.etc, "local.env"), tc.local)
			}
			if tc.localDir {
				if err := os.MkdirAll(filepath.Join(n.etc, "local.env"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if tc.notRaft {
				tc.o.RaftDir = n.lib
			}
			tc.o.Rejoin = true
			if tc.host != nil {
				tc.o.Host = tc.host
			}
			_, _, err := recoverQuorum(t, n, tc.o)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if tc.never != "" && strings.Contains(err.Error(), tc.never) {
				t.Fatalf("err = %v, has %q", err, tc.never)
			}
			if tc.want != "unit failed" && !exists(filepath.Join(n.lib, "raft", "raft-stable.bolt")) {
				t.Fatal("a refused rejoin moved the Raft log")
			}
			if tc.want != "unit failed" && exists(filepath.Join(n.etc, "cluster.env")) {
				t.Fatal("a refused rejoin wrote cluster.env")
			}
		})
	}
	t.Run("--peers without --rejoin", func(t *testing.T) {
		n := survivor(t, "")
		_, _, err := recoverQuorum(t, n, QuorumOptions{Peers: "server-1.servers.ns.svc:7001"})
		if !errors.Is(err, ErrUsage) || !strings.Contains(err.Error(), "--peers goes with --rejoin") || exists(filepath.Join(n.lib, "raft", peersFile)) {
			t.Fatalf("err = %v", err)
		}
	})
}

// seedClusterEnv is the cluster.env sandboxd init writes on the seed (as
// the operator's server 0 has it), cut to the lines that matter here.
const seedClusterEnv = `# written by sandboxd init
SB_ENABLE_CLUSTER=true
SB_NODE_ID=c-server-0
SB_RAFT_ADVERTISE_ADDR=c-server-0.c-servers.ns.svc:7000
SB_GOSSIP_ADVERTISE_ADDR=c-server-0.c-servers.ns.svc:7001
SB_CLUSTER_BOOTSTRAP=true
SB_GOSSIP_SECRET_KEY=c2VjcmV0LWtleQ==
`

// #2469: the seed rejoins with --peers. Its Raft log moves aside, and
// cluster.env turns the seed flag off and names the server that leads
// (SB_BOOTSTRAP_PEERS), so sandboxd starts as a joining server: config
// load needs both (internal/config: SB_BOOTSTRAP_PEERS is required when
// SB_CLUSTER_BOOTSTRAP=false). Every other line stays, and a shell that
// sources the file, as the chart's agent command does in a pod, reads the
// same values. A second --rejoin then needs no --peers: the node is no
// longer the seed.
func TestRecoverQuorumRejoinSeedWithPeers(t *testing.T) {
	now := time.Unix(1762500000, 0)
	const leader = "c-server-1.c-servers.ns.svc:7001"
	for _, tc := range []struct {
		name  string
		host  func(t *testing.T) Host
		peers string
		want  string // the SB_BOOTSTRAP_PEERS written
	}{
		{"in a pod", func(t *testing.T) Host { return maintenancePod(t) }, leader, leader},
		{"on a machine", func(*testing.T) Host { return &fakeHost{} }, " 10.0.0.6:7001 , [fd00::6]:7001", "10.0.0.6:7001,[fd00::6]:7001"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := survivor(t, "")
			env := filepath.Join(n.etc, "cluster.env")
			write(t, env, seedClusterEnv)
			if err := os.Chmod(env, 0o600); err != nil {
				t.Fatal(err)
			}
			res, out, err := recoverQuorum(t, n, QuorumOptions{Rejoin: true, Peers: tc.peers, Host: tc.host(t), now: func() time.Time { return now }})
			if err != nil {
				t.Fatalf("rejoin: %v\n%s", err, out)
			}
			if res.MovedAside == "" || exists(filepath.Join(n.lib, "raft")) || res.Settings != env {
				t.Fatalf("result %+v\n%s", res, out)
			}
			wantEnv := strings.Replace(seedClusterEnv, "SB_CLUSTER_BOOTSTRAP=true\n", "SB_CLUSTER_BOOTSTRAP=false\n", 1) + "SB_BOOTSTRAP_PEERS=" + tc.want + "\n"
			if got := read(t, env); got != wantEnv {
				t.Fatalf("cluster.env:\n%s\nwant:\n%s", got, wantEnv)
			}
			if st, err := os.Stat(env); err != nil || st.Mode().Perm() != 0o600 {
				t.Fatalf("cluster.env mode %v, %v", st.Mode(), err)
			}
			if !strings.Contains(out, "SB_CLUSTER_BOOTSTRAP=false, SB_BOOTSTRAP_PEERS="+tc.want) {
				t.Fatalf("output:\n%s", out)
			}
			merged, _, err := rejoinEnv(n.etc)
			if err != nil || envTrue(merged["SB_CLUSTER_BOOTSTRAP"]) || merged["SB_BOOTSTRAP_PEERS"] != tc.want {
				t.Fatalf("sandboxd would see %v, %v", merged, err)
			}
			sourced, err := exec.Command("/bin/sh", "-c", `set -a; . "$1"; printf '%s|%s' "$SB_CLUSTER_BOOTSTRAP" "$SB_BOOTSTRAP_PEERS"`, "sh", env).Output()
			if err != nil || string(sourced) != "false|"+tc.want {
				t.Fatalf("a shell sourcing cluster.env reads %q, %v", sourced, err)
			}
			write(t, filepath.Join(n.lib, "raft", "raft-stable.bolt"), "again")
			if _, out, err := recoverQuorum(t, n, QuorumOptions{Rejoin: true, now: func() time.Time { return now.Add(time.Second) }}); err != nil {
				t.Fatalf("a second --rejoin: %v\n%s", err, out)
			}
		})
	}
	t.Run("a move that fails leaves a joining server a second rejoin finishes", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root renames in a read-only folder")
		}
		n := survivor(t, "")
		env := filepath.Join(n.etc, "cluster.env")
		write(t, env, seedClusterEnv)
		if err := os.Chmod(n.lib, 0o555); err != nil {
			t.Fatal(err)
		}
		_, _, err := recoverQuorum(t, n, QuorumOptions{Rejoin: true, Peers: leader})
		if err := os.Chmod(n.lib, 0o755); err != nil {
			t.Fatal(err)
		}
		if err == nil || !exists(filepath.Join(n.lib, "raft", "raft-stable.bolt")) {
			t.Fatalf("err = %v; the log must stay when the move fails", err)
		}
		// Never the seed flag with no log: cluster.env was written first.
		if got := read(t, env); !strings.Contains(got, "SB_CLUSTER_BOOTSTRAP=false\n") || !strings.Contains(got, "SB_BOOTSTRAP_PEERS="+leader+"\n") {
			t.Fatalf("cluster.env after a failed move:\n%s", got)
		}
		res, out, err := recoverQuorum(t, n, QuorumOptions{Rejoin: true})
		if err != nil || res.MovedAside == "" || res.Settings != "" {
			t.Fatalf("the second --rejoin: %+v %v\n%s", res, err, out)
		}
	})
	t.Run("a server that is not the seed keeps its flag line", func(t *testing.T) {
		n := survivor(t, "")
		env := filepath.Join(n.etc, "cluster.env")
		write(t, env, "SB_CLUSTER_BOOTSTRAP=false\nSB_BOOTSTRAP_PEERS=10.0.0.1:7001\nSB_BOOTSTRAP_PEERS=10.0.0.2:7001\nSB_X=1")
		if _, out, err := recoverQuorum(t, n, QuorumOptions{Rejoin: true, Peers: leader}); err != nil || !strings.Contains(out, "wrote "+env+": SB_BOOTSTRAP_PEERS="+leader+";") {
			t.Fatalf("rejoin: %v\n%s", err, out)
		}
		if got, want := read(t, env), "SB_CLUSTER_BOOTSTRAP=false\nSB_BOOTSTRAP_PEERS="+leader+"\nSB_X=1\n"; got != want {
			t.Fatalf("cluster.env:\n%s\nwant:\n%s", got, want)
		}
	})
	// The survivor prints --peers with its own address from its files: in
	// a pod its stable name, never the pod IP the pod's env gives gossip.
	t.Run("the survivor prints its own address for --peers", func(t *testing.T) {
		for _, tc := range []struct {
			host Host
			want string
		}{
			{maintenancePod(t), "  kubectl exec <server pod> -- sandboxd recover-quorum --rejoin --peers " + leader + "\n"},
			{&fakeHost{}, "on the seed (its cluster.env has SB_CLUSTER_BOOTSTRAP=true), --rejoin also needs --peers " + leader + "\n"},
		} {
			n := survivor(t, "SB_GOSSIP_ADVERTISE_ADDR="+leader+"\n")
			t.Setenv("SB_GOSSIP_ADVERTISE_ADDR", "10.244.0.7:7001")
			_, out, err := recoverQuorum(t, n, QuorumOptions{Host: tc.host})
			if err != nil || !strings.Contains(out, tc.want) {
				t.Fatalf("err %v\n%s", err, out)
			}
		}
	})
}

func TestParsePeers(t *testing.T) {
	for _, tc := range []struct {
		raw, self, want, err string
	}{
		{raw: "", want: ""},
		{raw: "a.b.svc:7001", want: "a.b.svc:7001"},
		{raw: " a:1 ,b:65535", want: "a:1,b:65535"},
		{raw: "[fd00::1]:7001", want: "[fd00::1]:7001"},
		{raw: "a:7001,me:7001", self: "me:7001", want: "a:7001,me:7001"},
		{raw: "me:7001", self: "me:7001", err: "is this server itself"},
		{raw: "a", err: "is not host:port"},
		{raw: "a:0", err: "the port must be"},
		{raw: "a:70000", err: "the port must be"},
		{raw: "a:http", err: "the port must be"},
		{raw: "-a:7001", err: "is not a host name"},
		{raw: "a b:7001", err: "is not a host name"},
		{raw: "a;b:7001", err: "is not a host name"},
		{raw: "a:7001,", err: "is not host:port"},
	} {
		got, err := parsePeers(tc.raw, tc.self)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("parsePeers(%q) = %q, %v; want %q", tc.raw, got, err, tc.err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("parsePeers(%q) = %q, %v; want %q", tc.raw, got, err, tc.want)
		}
	}
}

// A log SB_RAFT_WAL_DIR put on a disk of its own goes aside with its Raft
// directory, under the same name; if the directory cannot move, the log is
// put back, so the node never keeps a Raft directory without its log.
// An env file sandboxd cannot read stops the rejoin before anything is
// written. RecoverQuorum reads sandboxd.env and cluster.env first (the
// node's own settings), so these run on the helpers directly.
func TestRejoinSettingsUnreadableFiles(t *testing.T) {
	for _, tc := range []struct {
		name, dir string // dir is the file made a folder
		write     bool   // writeRejoinSettings, not rejoinEnv
	}{
		{name: "sandboxd.env unreadable", dir: "sandboxd.env"},
		{name: "cluster.env unreadable", dir: "cluster.env"},
		{name: "local.env unreadable", dir: "local.env"},
		{name: "cluster.env unreadable on write", dir: "cluster.env", write: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := t.TempDir()
			if err := os.Mkdir(filepath.Join(cfg, tc.dir), 0o700); err != nil {
				t.Fatal(err)
			}
			if tc.write {
				path, err := writeRejoinSettings(cfg, nil, true, "a:7001")
				if err == nil || path != "" {
					t.Fatalf("writeRejoinSettings = %q, %v; want an error", path, err)
				}
				return
			}
			env, local, err := rejoinEnv(cfg)
			if err == nil || env != nil || local != nil {
				t.Fatalf("rejoinEnv = %v, %v, %v; want an error", env, local, err)
			}
		})
	}
}

func TestRecoverQuorumRejoinMovesALogOnItsOwnDisk(t *testing.T) {
	setup := func(t *testing.T) (node, string) {
		own := filepath.Join(t.TempDir(), "disk", "raft-wal")
		n := survivor(t, "SB_RAFT_WAL_DIR="+own+"\n")
		write(t, filepath.Join(n.lib, "raft", raftlogdir.LocationFile), own+"\n")
		write(t, filepath.Join(own, "wal-meta.db"), "meta")
		return n, own
	}
	t.Run("moved aside together", func(t *testing.T) {
		n, own := setup(t)
		res, out, err := recoverQuorum(t, n, QuorumOptions{Rejoin: true})
		if err != nil {
			t.Fatalf("rejoin: %v\n%s", err, out)
		}
		if res.MovedAsideLog != own+".pre-rejoin.1762500000" || res.MovedAside != filepath.Join(n.lib, "raft.pre-rejoin.1762500000") {
			t.Fatalf("moved aside %+v\n%s", res, out)
		}
		if exists(own) || read(t, filepath.Join(res.MovedAsideLog, "wal-meta.db")) != "meta" || !strings.Contains(out, "its log") {
			t.Fatalf("the log was not moved aside:\n%s", out)
		}
		// A second rejoin in the same second takes a name free for both.
		write(t, filepath.Join(n.lib, "raft", "raft-stable.bolt"), "new")
		write(t, filepath.Join(n.lib, "raft", raftlogdir.LocationFile), own+"\n")
		write(t, filepath.Join(own, "wal-meta.db"), "meta2")
		res, _, err = recoverQuorum(t, n, QuorumOptions{Rejoin: true})
		if err != nil || res.MovedAsideLog != own+".pre-rejoin.1762500000.1" || res.MovedAside != filepath.Join(n.lib, "raft.pre-rejoin.1762500000.1") {
			t.Fatalf("second rejoin %+v %v", res, err)
		}
	})
	t.Run("put back when the directory cannot move", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root renames in a read-only directory")
		}
		n, own := setup(t)
		if err := os.Chmod(n.lib, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(n.lib, 0o700) })
		if _, out, err := recoverQuorum(t, n, QuorumOptions{Rejoin: true}); err == nil {
			t.Fatalf("rejoin moved a directory it could not:\n%s", out)
		}
		if read(t, filepath.Join(own, "wal-meta.db")) != "meta" {
			t.Fatal("the log was left aside")
		}
	})
	t.Run("a log that cannot move stops the rejoin", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root renames in a read-only directory")
		}
		n, own := setup(t)
		disk := filepath.Dir(own)
		if err := os.Chmod(disk, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(disk, 0o700) })
		_, _, err := recoverQuorum(t, n, QuorumOptions{Rejoin: true})
		if err == nil || !strings.Contains(err.Error(), "not the disk's mount point") {
			t.Fatalf("rejoin = %v; want the log's move refused", err)
		}
		if !exists(filepath.Join(n.lib, "raft")) || read(t, filepath.Join(own, "wal-meta.db")) != "meta" {
			t.Fatal("something moved although the log could not")
		}
	})
	t.Run("a log directory already gone", func(t *testing.T) {
		n, own := setup(t)
		if err := os.RemoveAll(own); err != nil {
			t.Fatal(err)
		}
		if res, out, err := recoverQuorum(t, n, QuorumOptions{Rejoin: true}); err != nil || res.MovedAsideLog != "" || res.MovedAside == "" {
			t.Fatalf("rejoin %+v %v\n%s", res, err, out)
		}
	})
	t.Run("a bad record", func(t *testing.T) {
		n, _ := setup(t)
		write(t, filepath.Join(n.lib, "raft", raftlogdir.LocationFile), "relative\n")
		if _, _, err := recoverQuorum(t, n, QuorumOptions{Rejoin: true}); err == nil || !exists(filepath.Join(n.lib, "raft")) {
			t.Fatalf("rejoin with a bad record = %v; want refused, nothing moved", err)
		}
	})
}

// In split, recover-quorum moves aside only the log folder SB_RAFT_WAL_DIR
// names: a record (sandboxd's user's to write) naming another folder stops
// it before anything moves.
func TestRecoverQuorumRejoinInSplitTakesTheLogOnlyFromTheEnv(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "root-only")
	write(t, filepath.Join(outside, "keep"), "root's")
	n := survivor(t, "SB_PRIVILEGE_MODE=split\n")
	write(t, filepath.Join(n.lib, "raft", raftlogdir.LocationFile), outside+"\n")
	if _, out, err := recoverQuorum(t, n, QuorumOptions{Rejoin: true}); err == nil || !strings.Contains(err.Error(), "SB_RAFT_WAL_DIR") {
		t.Fatalf("rejoin with the agent's record: %v, want a refusal\n%s", err, out)
	}
	if read(t, filepath.Join(outside, "keep")) != "root's" || !exists(filepath.Join(n.lib, "raft", "raft-stable.bolt")) {
		t.Fatal("a refused rejoin moved something")
	}

	// The folder SB_RAFT_WAL_DIR names is moved aside, as in single.
	own := filepath.Join(t.TempDir(), "disk", "raft-wal")
	n = survivor(t, "SB_PRIVILEGE_MODE=split\nSB_RAFT_WAL_DIR="+own+"\n")
	write(t, filepath.Join(n.lib, "raft", raftlogdir.LocationFile), own+"\n")
	write(t, filepath.Join(own, "wal-meta.db"), "meta")
	res, out, err := recoverQuorum(t, n, QuorumOptions{Rejoin: true})
	if err != nil || res.MovedAsideLog != own+".pre-rejoin.1762500000" {
		t.Fatalf("rejoin with the configured log: %+v %v\n%s", res, err, out)
	}
}
