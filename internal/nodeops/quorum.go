package nodeops

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/nodeupgrade"
	"github.com/aerol-ai/microvm/internal/raftlogdir"
)

// peersFile is the file sandboxd's Raft setup reads at boot for lost-quorum
// recovery (internal/cluster/raft_recovery.go). Once applied, it is renamed
// peers.json.applied.<unix>.
const peersFile = "peers.json"

// raftStateNames are the files and directories internal/cluster/raft.go
// keeps in a Raft data directory. One of them means there is a log to
// recover; none means a wrong --raft-dir.
var raftStateNames = []string{"raft-stable.bolt", "raft-log.bolt", "raft-wal", "snapshots"}

// nodeIDPattern is internal/config's SB_NODE_ID rule.
var nodeIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// QuorumOptions is one `sandboxd recover-quorum`.
type QuorumOptions struct {
	ConfigDir string
	// RaftDir, NodeID and RaftAddress default to this node's own
	// (SB_RAFT_DATA_DIR, SB_NODE_ID, SB_RAFT_ADVERTISE_ADDR).
	RaftDir     string
	NodeID      string
	RaftAddress string
	// Force overwrites an existing peers.json.
	Force bool
	// Rejoin is the other half of the runbook, run on each lost server
	// once the survivor leads: its stale Raft directory is moved aside, so
	// it comes back as a new member instead of voting with an old
	// configuration.
	Rejoin bool
	// Peers is --peers: with Rejoin, the gossip addresses (host:port,
	// comma-separated) of the cell this server joins. cluster.env gets
	// them as SB_BOOTSTRAP_PEERS, and on the seed SB_CLUSTER_BOOTSTRAP
	// goes false, so the seed can rejoin too (#2469).
	Peers string
	// BackupOutput is where the backup taken before peers.json goes; empty
	// picks <state dir>/backups/pre-recover-quorum-<host>-<time>.tar.gz.
	BackupOutput string
	NoBackup     bool
	// Start starts sandboxd afterwards and waits until the recovery is
	// applied (or, with Rejoin, until /health answers).
	Start   bool
	Timeout time.Duration
	Version string
	Host    Host
	Out     io.Writer

	now      func() time.Time
	hostname func() (string, error)
	poll     time.Duration
}

// QuorumResult says what recover-quorum wrote.
type QuorumResult struct {
	PeersFile string
	Backup    string
	// Applied is the peers.json.applied.<unix> sandboxd renamed it to.
	Applied string
	// MovedAside is the stale Raft directory a rejoin kept.
	MovedAside string
	// MovedAsideLog is its log, kept beside its own directory when
	// SB_RAFT_WAL_DIR put it on a disk of its own.
	MovedAsideLog string
	// Settings is the cluster.env a rejoin with --peers wrote.
	Settings string
}

// peer is one server in peers.json, in the script's field order.
type peer struct {
	ID       string `json:"id"`
	Address  string `json:"address"`
	NonVoter bool   `json:"non_voter"`
	Suffrage string `json:"suffrage"`
}

// RecoverQuorum makes this server the only voter of its Raft log, for a
// cluster that lost most of its servers for good
// (setup/runbooks/lost-quorum-recovery.md). It writes peers.json, which
// sandboxd applies at its next start. It refuses while sandboxd runs here,
// on a node that keeps no Raft log, and with a node ID other than this
// node's, and it backs the node up first.
func RecoverQuorum(ctx context.Context, o QuorumOptions) (QuorumResult, error) {
	o.defaults()
	var res QuorumResult
	if strings.TrimSpace(o.Peers) != "" && !o.Rejoin {
		return res, usageErr("--peers goes with --rejoin: it names a server of the cell this server joins")
	}
	if o.Start {
		// First of all: in a pod, --start would fail only after the backup
		// and peers.json, or the rejoin's move (refuseStartInPod).
		cmd := "sandboxd recover-quorum"
		if o.Rejoin {
			cmd += " --rejoin"
		}
		if err := refuseStartInPod(o.Host, cmd); err != nil {
			return res, err
		}
	}
	node, err := ReadNode(o.ConfigDir)
	if err != nil {
		return res, err
	}
	if !holdsRaft(node.NodeRole) {
		return res, fmt.Errorf("this node's role is %q; only a server keeps a Raft log", node.NodeRole)
	}
	fill(&o.RaftDir, node.RaftDir)
	if o.Rejoin {
		return rejoin(ctx, o, node)
	}
	fill(&o.NodeID, node.NodeID)
	fill(&o.RaftAddress, node.RaftAddress)
	if o.NodeID == "" || o.RaftAddress == "" {
		return res, usageErr("--node-id and --raft-address are required (this node's env files set neither SB_NODE_ID nor SB_RAFT_ADVERTISE_ADDR)")
	}
	if !nodeIDPattern.MatchString(o.NodeID) {
		return res, usageErr("--node-id %q is not a node ID", o.NodeID)
	}
	if node.NodeID != "" && o.NodeID != node.NodeID {
		// Raft knows this node by SB_NODE_ID. A peers.json naming another
		// ID leaves it out of its own configuration, with no leader ever.
		return res, usageErr("--node-id %s is not this node: its SB_NODE_ID is %s; run recover-quorum on the survivor itself", o.NodeID, node.NodeID)
	}
	if err := checkRaftAddress(o.RaftAddress); err != nil {
		return res, usageErr("--raft-address: %v", err)
	}
	if !hasRaftState(o.RaftDir) {
		return res, fmt.Errorf("no Raft data in %s; is this the right --raft-dir?", o.RaftDir)
	}
	if o.Host.UnitActive(ctx, sandboxdUnit) {
		return res, fmt.Errorf("sandboxd is running here; stop sandboxd on every surviving server first (%s)", quorumStopHint(o.Host))
	}
	peers := filepath.Join(o.RaftDir, peersFile)
	if exists(peers) && !o.Force {
		return res, fmt.Errorf("%s already exists; pass --force to overwrite", peers)
	}

	// The runbook's step 2: back the survivor up before its log changes.
	// There is no clean way back from RecoverCluster except this archive.
	if !o.NoBackup {
		out := o.BackupOutput
		if out == "" {
			host, _ := o.hostname()
			out = filepath.Join(filepath.Dir(node.StateDB), "backups",
				fmt.Sprintf("pre-recover-quorum-%s-%s.tar.gz", host, o.now().UTC().Format(restoreStamp)))
		}
		b, err := Backup(ctx, BackupOptions{Output: out, ConfigDir: node.ConfigDir, RaftDir: o.RaftDir,
			Version: o.Version, Host: o.Host, Out: o.Out, now: o.now, hostname: o.hostname})
		if err != nil {
			return res, fmt.Errorf("backup before recovery: %w (pass --no-backup to skip it)", err)
		}
		res.Backup = b.Output
	}

	data, err := json.MarshalIndent([]peer{{ID: o.NodeID, Address: o.RaftAddress, Suffrage: "Voter"}}, "", "  ")
	if err != nil {
		return res, err
	}
	if err := writeFileAtomic(peers, append(data, '\n'), 0o600); err != nil {
		return res, err
	}
	res.PeersFile = peers
	fmt.Fprintf(o.Out, "wrote %s: %s at %s is the only voter\n", peers, o.NodeID, o.RaftAddress)
	if !o.Start {
		if inPodHost(o.Host) {
			fmt.Fprintln(o.Out, "now "+podStartHint+" (this server only; every other server stays in maintenance mode); successful recovery renames the file to peers.json.applied.<unix>")
		} else {
			fmt.Fprintln(o.Out, "start sandboxd on this node only; successful recovery renames the file to peers.json.applied.<unix>")
		}
		printRejoinSteps(o.Out, o.Host, node.GossipAddress)
		return res, nil
	}
	started := o.now()
	if _, err := startAndWait(ctx, o.Host, o.Out, node.HealthURL, o.Timeout, o.poll); err != nil {
		return res, err
	}
	applied, err := waitApplied(ctx, o.RaftDir, started, o.Timeout, o.poll)
	if err != nil {
		return res, err
	}
	res.Applied = applied
	fmt.Fprintf(o.Out, "recovery applied (%s); this node leads a one-server cluster\n", filepath.Base(applied))
	printRejoinSteps(o.Out, o.Host, node.GossipAddress)
	return res, nil
}

// rejoin moves a lost server's stale Raft directory aside, so it rejoins
// the recovered cluster as a new voter. Started with its old log, it would
// still count the old servers as voters and could elect a second leader
// with another lost server.
//
// The seed (SB_CLUSTER_BOOTSTRAP=true) needs --peers (#2469). With an
// empty Raft directory and the bootstrap flag, sandboxd would start a new
// one-server cluster of its own: a second leader. The flag alone cannot
// be turned off: the seed's cluster.env names no SB_BOOTSTRAP_PEERS, which
// config load then requires. --peers writes both into cluster.env, so the
// seed starts as any joining server does: no Raft configuration of its
// own, gossip to the server that leads, and that leader adds it as a
// voter. Without --peers it is refused, as before, and nothing moves.
//
// cluster.env is written before the log moves. If the move then fails,
// the seed is already a joining server with its old log in place, which is
// every other lost server's state before its rejoin; a second --rejoin
// finishes it. The other order could leave the seed with the flag on and
// no log, which starts a second cell.
func rejoin(ctx context.Context, o QuorumOptions, node Node) (QuorumResult, error) {
	var res QuorumResult
	env, local, err := rejoinEnv(node.ConfigDir)
	if err != nil {
		return res, err
	}
	seed := envTrue(env["SB_CLUSTER_BOOTSTRAP"])
	peers, err := parsePeers(o.Peers, node.GossipAddress)
	if err != nil {
		return res, usageErr("--peers: %v", err)
	}
	if seed && peers == "" {
		// Recovering it is right only while no other server leads: a
		// second recovery is a second cell. Once another leads, --peers
		// names it. Until then the seed stays down: a new server keeps a
		// lost one's ID and DNS name, and with an empty Raft configuration
		// it grants its vote, so the old seed on its old log could win its
		// old majority and lead a second cell.
		return res, fmt.Errorf("this is the seed server (SB_CLUSTER_BOOTSTRAP=true in %s), and without --peers it cannot rejoin a cell another server leads (#2469): with its Raft log moved aside it would start a cell of its own, and with SB_CLUSTER_BOOTSTRAP=false sandboxd does not start without SB_BOOTSTRAP_PEERS. %s", node.ConfigDir, seedWayOut(o.Host))
	}
	if o.Host.UnitActive(ctx, sandboxdUnit) {
		return res, fmt.Errorf("sandboxd is running here; stop it first (%s)", quorumStopHint(o.Host))
	}
	if exists(o.RaftDir) && !hasRaftState(o.RaftDir) && !emptyDir(o.RaftDir) {
		// A wrong --raft-dir (the state directory itself) must never be
		// moved away.
		return res, fmt.Errorf("%s holds no Raft data; is this the right --raft-dir?", o.RaftDir)
	}
	// A log SB_RAFT_WAL_DIR put on a disk of its own goes aside with its
	// directory, under the same name: left in place, it is a log the new
	// Raft directory does not name, and sandboxd refuses to start on it. In
	// privilege mode split the record is sandboxd's user's to write, so the
	// folder moved aside comes only from SB_RAFT_WAL_DIR (raftlogdir.Trusted).
	walDir, err := raftlogdir.Trusted(o.RaftDir, node.RaftWALDir, node.Split)
	if err != nil {
		return res, err
	}
	if walDir != "" && !exists(walDir) {
		walDir = ""
	}
	if peers != "" {
		written, err := writeRejoinSettings(node.ConfigDir, local, seed, peers)
		if err != nil {
			return res, err
		}
		res.Settings = written
		fmt.Fprintf(o.Out, "wrote %s: %s; this server joins the cell through %s\n", written, rejoinSettingsLine(seed, peers), peers)
	}
	if exists(o.RaftDir) {
		stamp := fmt.Sprintf(".pre-rejoin.%d", o.now().Unix())
		suffix := stamp
		for i := 1; exists(o.RaftDir+suffix) || (walDir != "" && exists(walDir+suffix)); i++ {
			suffix = fmt.Sprintf("%s.%d", stamp, i)
		}
		if walDir != "" {
			if err := os.Rename(walDir, walDir+suffix); err != nil {
				return res, fmt.Errorf("move the Raft log aside: %w (SB_RAFT_WAL_DIR must be a directory on its disk, not the disk's mount point)", err)
			}
			res.MovedAsideLog = walDir + suffix
		}
		aside := o.RaftDir + suffix
		if err := os.Rename(o.RaftDir, aside); err != nil {
			if walDir != "" {
				// Back as it was: a Raft directory without its log is worse
				// than one not moved at all.
				_ = os.Rename(walDir+suffix, walDir)
			}
			return res, err
		}
		res.MovedAside = aside
		fmt.Fprintf(o.Out, "moved aside: %s -> %s (keep it until the cluster is healthy and backed up)\n", o.RaftDir, aside)
		if walDir != "" {
			fmt.Fprintf(o.Out, "moved aside: %s -> %s, its log\n", walDir, res.MovedAsideLog)
		}
	} else {
		fmt.Fprintf(o.Out, "%s does not exist; nothing to move aside\n", o.RaftDir)
	}
	if !o.Start {
		if inPodHost(o.Host) {
			fmt.Fprintln(o.Out, "now "+podStartHint+"; it rejoins through gossip and the leader adds it as a voter")
		} else {
			fmt.Fprintln(o.Out, "start sandboxd: it rejoins through gossip and the leader adds it as a voter")
		}
		return res, nil
	}
	_, err = startAndWait(ctx, o.Host, o.Out, node.HealthURL, o.Timeout, o.poll)
	return res, err
}

// On a machine, an old server must stay down until it runs on a new Raft
// log, and install.sh's health watchdog works against that: its timer
// starts a failed sandboxd again every 30 s, disabled or not. So these are
// the lines lost-quorum-recovery.md gives, in this order:
//   - the timer first, then a watchdog run already in progress (stopping
//     the timer does not stop it, and it may be about to start sandboxd),
//     then sandboxd, then the failed state the watchdog acts on;
//   - a check that both are inactive;
//   - back on only once the server runs on its new log. A timer that was
//     off for a while can come back "elapsed", with no next run (systemd
//     255: its Persistent stamp counts OnBootSec as fired, and
//     OnUnitActiveSec has no base), so one run of the service by hand
//     starts its cycle again. That run lands in sandboxd's first 120 s,
//     where the watchdog only records a failed probe and never restarts.
//     install.sh's timer now has OnActiveSec for this, but a node keeps an
//     older install.sh's timer until install.sh runs there again.
const (
	machineStopLine    = "sudo systemctl disable --now sandboxd-healthcheck.timer && sudo systemctl stop sandboxd-healthcheck.service && sudo systemctl disable --now sandboxd && sudo systemctl reset-failed sandboxd"
	machineStoppedLine = "systemctl is-active sandboxd sandboxd-healthcheck.timer"
	machineStartLine   = "sudo systemctl enable --now sandboxd sandboxd-healthcheck.timer && sudo systemctl start sandboxd-healthcheck.service"
	machineTimerLine   = "systemctl list-timers sandboxd-healthcheck.timer"
)

// quorumStopHint is how recover-quorum says to stop sandboxd: on a machine,
// lost-quorum-recovery.md's step 1, which also keeps the watchdog from
// starting it again; in a pod, maintenance mode. backup and restore keep
// the plain stop (stopHint): they run on a cluster that still leads.
func quorumStopHint(h Host) string {
	if _, ok := h.(interface{ StopHint() string }); ok {
		return stopHint(h)
	}
	return machineStopLine + "; then " + machineStoppedLine + " must print inactive twice"
}

// seedWayOut is what a refused seed does instead: recover only while no
// server leads, else rejoin with --peers (#2469); a machine can also join
// again from nothing.
func seedWayOut(h Host) string {
	if inPodHost(h) {
		return "If no server leads yet, recover on this server instead (kubernetes.md, \"Recover from lost servers\"). If another server already leads, do not recover here: that makes a second cell. Run this again with --peers and the leading server's gossip address, which its recover-quorum printed (for example --peers <cluster>-server-1.<cluster>-servers.<namespace>.svc:7001). Until then leave this server in maintenance mode; the operator replaces no lost server until it leaves. Out of maintenance mode sandboxd starts on its old Raft log, and a new server can vote it in as a second leader"
	}
	return "If no server leads yet and this server has the newest Raft state, recover on this server instead (lost-quorum-recovery.md, \"Pick the Recovery Node\"). If another server already leads, do not recover here: that makes a second cell. Run this again with --peers and the leading server's gossip address (host:7001), which its recover-quorum printed; this server then keeps its disk. Or join this server again (lost-quorum-recovery.md, \"Rejoin Other Nodes\": aerolvm delete node, sandboxd reset --yes, a new server join line), before any other server rejoins. Keep sandboxd and its health timer stopped and disabled on this server until it rejoins or is reset (" + machineStopLine + "; then " + machineStoppedLine + " must print inactive twice): started on its old Raft log, it can win its old majority from servers that are rejoining. The health timer starts a failed sandboxd again within 30 seconds, and neither stop nor disable prevents that. The join line turns both back on, as does the systemctl enable after a rejoin; after either, run sudo systemctl start sandboxd-healthcheck.service, and check that " + machineTimerLine + " shows a NEXT time"
}

// printRejoinSteps says how the other servers come back. self is this
// server's gossip address as its files set it (its stable name in a pod),
// which --peers names; empty when they set none.
//
// In a pod every --rejoin names it: the seed has no peers of its own
// (#2469), and another server's are the pod IPs gossip showed it when it
// joined (the operator sets SB_GOSSIP_ADVERTISE_ADDR to the pod IP), which
// change when a pod restarts, as maintenance mode does.
func printRejoinSteps(out io.Writer, h Host, self string) {
	if self == "" {
		self = "<this server's gossip address, host:7001>"
	}
	if inPodHost(h) {
		fmt.Fprintln(out, `next, on every other server, one at a time and only once this node leads:
  kubectl annotate aerolnode <server> aerolvm.io/maintenance=true
  kubectl exec <server pod> -- sandboxd recover-quorum --rejoin --peers `+self+`
  kubectl annotate aerolnode <server> aerolvm.io/maintenance-
never start another server with its old Raft directory: it still counts the lost servers as voters`)
		return
	}
	// Not a plain stop: see machineStopLine. Both go back on only after
	// --rejoin worked (&&): on the seed it refuses, and an enable --now
	// there would start the old log anyway.
	fmt.Fprintln(out, "next, on every other server, one at a time and only once this node leads:\n"+
		"  "+machineStopLine+"\n"+
		"  "+machineStoppedLine+"   # inactive, twice\n"+
		"  sudo sandboxd recover-quorum --rejoin --start && "+machineStartLine+"\n"+
		"  "+machineTimerLine+"   # NEXT shows a time\n"+
		"on the seed (its cluster.env has SB_CLUSTER_BOOTSTRAP=true), --rejoin also needs --peers "+self+"\n"+
		"never start another server with its old Raft directory: it still counts the lost servers as voters")
}

func (o *QuorumOptions) defaults() {
	if o.Out == nil {
		o.Out = io.Discard
	}
	if o.now == nil {
		o.now = time.Now
	}
	if o.hostname == nil {
		o.hostname = os.Hostname
	}
	if o.Timeout <= 0 {
		o.Timeout = 3 * time.Minute
	}
	if o.poll <= 0 {
		o.poll = time.Second
	}
}

// checkRaftAddress wants the host:port the other servers dial: a wildcard
// bind address would make the node unreachable as the leader.
func checkRaftAddress(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if host == "" {
		return fmt.Errorf("%q has no host", addr)
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		return fmt.Errorf("%q is a bind address; give the address other servers dial (SB_RAFT_ADVERTISE_ADDR)", addr)
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("%q has no valid port", addr)
	}
	return nil
}

func emptyDir(dir string) bool {
	entries, err := os.ReadDir(dir)
	return err == nil && len(entries) == 0
}

func hasRaftState(dir string) bool {
	for _, n := range raftStateNames {
		if exists(filepath.Join(dir, n)) {
			return true
		}
	}
	return false
}

// waitApplied waits for sandboxd to rename peers.json after applying it.
func waitApplied(ctx context.Context, dir string, since time.Time, timeout, poll time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	for {
		if !exists(filepath.Join(dir, peersFile)) {
			if m, _ := filepath.Glob(filepath.Join(dir, peersFile+".applied.*")); len(m) > 0 {
				newest := ""
				var newestAt int64
				for _, p := range m {
					at, err := strconv.ParseInt(strings.TrimPrefix(filepath.Base(p), peersFile+".applied."), 10, 64)
					if err == nil && at >= newestAt {
						newest, newestAt = p, at
					}
				}
				if newest != "" && newestAt >= since.Unix()-1 {
					return newest, nil
				}
			}
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("sandboxd did not apply %s within %s; see journalctl -u sandboxd", filepath.Join(dir, peersFile), timeout)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(poll):
		}
	}
}

// peerHostPattern is a --peers host that is not an IP address: a DNS
// name. In a pod the agent's shell sources cluster.env (the chart's agent
// command), so a value with anything else in it never gets there.
var peerHostPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

// parsePeers checks --peers: host:port entries, comma-separated, as
// SB_BOOTSTRAP_PEERS holds them, and returns them in that form. self is
// this server's own gossip address: peers that name only it reach no
// cell.
func parsePeers(raw, self string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	var out []string
	onlySelf := self != ""
	for _, p := range strings.Split(raw, ",") {
		p = strings.TrimSpace(p)
		host, port, err := net.SplitHostPort(p)
		if err != nil {
			return "", fmt.Errorf("%q is not host:port", p)
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("%q: the port must be a number from 1 to 65535", p)
		}
		if net.ParseIP(host) == nil && !peerHostPattern.MatchString(host) {
			return "", fmt.Errorf("%q: %q is not a host name or an IP address", p, host)
		}
		addr := net.JoinHostPort(host, port)
		out = append(out, addr)
		if !strings.EqualFold(addr, self) {
			onlySelf = false
		}
	}
	if onlySelf {
		return "", fmt.Errorf("%s is this server itself; name a server of the cell that leads now", raw)
	}
	return strings.Join(out, ","), nil
}

// rejoinEnv is every env file sandboxd loads, merged in its order:
// sandboxd.env, cluster.env, then local.env (the machine's own drop-in,
// nodeupgrade.NodeEnvFiles), and local.env alone. The seed check and the
// settings --peers writes are judged on what sandboxd will see.
func rejoinEnv(configDir string) (env, local map[string]string, err error) {
	if env, err = readEnv(configDir); err != nil {
		return nil, nil, err
	}
	local, err = nodeupgrade.ReadEnvFile(filepath.Join(configDir, "local.env"))
	if err != nil && !os.IsNotExist(err) {
		return nil, nil, err
	}
	for k, v := range local {
		env[k] = v
	}
	return env, local, nil
}

func envTrue(v string) bool {
	v = strings.ToLower(strings.TrimSpace(v))
	return v == "true" || v == "1"
}

// rejoinSettingsLine is what writeRejoinSettings sets, for the output.
func rejoinSettingsLine(seed bool, peers string) string {
	if seed {
		return "SB_CLUSTER_BOOTSTRAP=false, SB_BOOTSTRAP_PEERS=" + peers
	}
	return "SB_BOOTSTRAP_PEERS=" + peers
}

// writeRejoinSettings sets SB_BOOTSTRAP_PEERS, and on the seed
// SB_CLUSTER_BOOTSTRAP=false, in cluster.env, and keeps every other line.
// local.env (local) is loaded after cluster.env, so a value it sets wins:
// that is refused before anything is written. It returns the file it
// wrote.
func writeRejoinSettings(configDir string, local map[string]string, seed bool, peers string) (string, error) {
	for _, k := range []string{"SB_CLUSTER_BOOTSTRAP", "SB_BOOTSTRAP_PEERS"} {
		if _, set := local[k]; set {
			return "", fmt.Errorf("%s sets %s, and sandboxd loads it after cluster.env; remove that line there first", filepath.Join(configDir, "local.env"), k)
		}
	}
	path := filepath.Join(configDir, "cluster.env")
	raw, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return "", err
	}
	want := map[string]string{"SB_BOOTSTRAP_PEERS": peers}
	keys := []string{"SB_BOOTSTRAP_PEERS"}
	if seed {
		want["SB_CLUSTER_BOOTSTRAP"] = "false"
		keys = append([]string{"SB_CLUSTER_BOOTSTRAP"}, keys...)
	}
	var b strings.Builder
	done := map[string]bool{}
	for line := range strings.Lines(string(raw)) {
		if k, _, ok := envKV(line); ok {
			if v, mine := want[k]; mine {
				if !done[k] {
					b.WriteString(k + "=" + v + "\n")
					done[k] = true
				}
				continue
			}
		}
		b.WriteString(line)
		if !strings.HasSuffix(line, "\n") {
			b.WriteByte('\n')
		}
	}
	for _, k := range keys {
		if !done[k] {
			b.WriteString(k + "=" + want[k] + "\n")
		}
	}
	mode := os.FileMode(0o600)
	if st, err := os.Stat(path); err == nil {
		mode = st.Mode().Perm()
	}
	return path, writeFileAtomic(path, []byte(b.String()), mode)
}

func readEnvValue(configDir, key string) string {
	env, err := readEnv(configDir)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(env[key])
}

// writeFileAtomic replaces path with data in one rename.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Chmod(mode)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	syncDir(filepath.Dir(path))
	return nil
}
