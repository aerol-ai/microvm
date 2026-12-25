// Package nodeupgrade replaces this node's binaries safely: `sandboxd
// upgrade node` (plans/kubectl-style-cluster-ops.md §6.3). Every way a
// binary gets replaced ends here: the command run by hand, install.sh's
// re-run (eng D7), and later the cluster rollout and single-node routes,
// which only launch the command under systemd-run (Launch). The command
// keeps the old files as *.prev, backs the database up before the new
// binary touches it, keeps Firecracker VMs running across the restart,
// and puts the old files back when the new set does not come up.
//
// Boot recovery (Recover) runs at sandboxd start: an upgrade the machine
// lost mid-swap (a reboot, a killed upgrader) is completed when every new
// file is in place and reverted otherwise, so a node never runs a
// half-swapped set.
//
// Every effect outside the files the upgrader owns (systemctl, the cgroup
// and proc trees, the network, executing a binary) goes through Host or a
// root path in Paths, so the tests run offline and unprivileged.
package nodeupgrade

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/pkg/runtimeoffer"
)

// Defaults for a node install.sh set up.
const (
	DefaultEnvFile  = "/etc/sandboxd/sandboxd.env"
	DefaultNodeJSON = "/etc/sandboxd/node.json"
	// DefaultReleaseURL is the GitHub release download base install.sh
	// uses. A file is fetched from <base>/<version>/<asset>.
	DefaultReleaseURL = "https://github.com/aerol-ai/microvm/releases/download"

	defaultDBPath   = "/var/lib/sandboxd/state.db"
	defaultToolboxd = "/usr/local/bin/toolboxd"
	defaultCaddy    = "/usr/bin/caddy"
	defaultGateway  = "/run/aerolvm/egress-gateway.sock"
	// The daemon's own defaults (internal/config), which install.sh leaves
	// unset on a single node.
	defaultFirecracker = "/usr/local/bin/firecracker"
	defaultJailer      = "/usr/local/bin/jailer"
	defaultKernel      = "/var/lib/sandboxd/firecracker/vmlinux"

	sandboxdUnit = "sandboxd"
	caddyUnit    = "caddy"
	gatewayUnit  = "aerolvm-egress-gateway"

	// storeOpenedName is the boot marker sandboxd writes once its store has
	// opened and migrated (WriteStoreOpenedMarker).
	storeOpenedName = "store-opened"
	// hostSetupName records the hash of the install.sh that last set this
	// host up (host apply, or a caller that applied it itself).
	hostSetupName = "host-setup.sha256"
)

// Paths are the files and roots one upgrade works on.
type Paths struct {
	EnvFile  string
	NodeJSON string
	// StateDir holds the lock, each op's record, the staged files and the
	// database backups: /var/lib/sandboxd/upgrade.
	StateDir string
	DBPath   string
	// Installed binaries. Caddy is empty on a node without Caddy (local
	// mode, SB_ENABLE_CADDY=false).
	Sandboxd string
	Toolboxd string
	Caddy    string
	// CgroupRoot and ProcRoot are /sys/fs/cgroup and /proc.
	CgroupRoot string
	ProcRoot   string
	// HealthURL is sandboxd's /health on this host.
	HealthURL string
	// GatewaySocket is the egress gateway's control socket.
	GatewaySocket string
	// ReleaseURL is the download base when a request has no --from.
	ReleaseURL string
	// AllowUnsigned is SB_UPGRADE_ALLOW_UNSIGNED=true in the node's env
	// files: this node installs files no release signature covers (a dev
	// or test fleet that upgrades its own builds over the API). A node
	// setting, never a request field, so only who can write the node's
	// /etc/sandboxd can turn the check off (signature.go).
	AllowUnsigned bool
	// Split is a node in privilege mode split (SB_PRIVILEGE_MODE): sandboxd
	// runs as a user with no rights, so its data folder is no place for
	// root's upgrade files (errSplitStateDir).
	Split bool
	// RootdDir holds the root helper and its signed manifest on a split
	// node (SB_ROOTD_BIN_DIR, DefaultRootdDir); empty on a single node,
	// which runs no helper.
	RootdDir string
	// Firecracker, Jailer and Kernel are the KVM backend's files
	// (SB_FIRECRACKER_BINARY, SB_JAILER_BINARY, SB_FIRECRACKER_KERNEL, with
	// the daemon's defaults); the kernel's build config is Kernel plus
	// ".config". All three are empty on a node that runs no Firecracker, or
	// runs it on the Nitro backend, whose files are not these.
	Firecracker string
	Jailer      string
	Kernel      string
	// Caddyfile is the file Caddy starts from; CaddyAdminSocket is the
	// admin socket sandboxd's env files name (SB_CADDY_ADMIN_URL), empty
	// when they name a TCP address. Both are empty on a node without Caddy.
	Caddyfile        string
	CaddyAdminSocket string
}

// StateDirFor is the upgrade state directory for a database path: the
// upgrade directory beside the database, so the upgrader and the daemon's
// boot recovery agree on it without another setting.
func StateDirFor(dbPath string) string {
	return filepath.Join(filepath.Dir(dbPath), "upgrade")
}

// StoreOpenedMarkerPath is the boot marker for a database path.
func StoreOpenedMarkerPath(dbPath string) string {
	return filepath.Join(filepath.Dir(dbPath), storeOpenedName)
}

// storeOpened is the marker's content: which build opened the store, when.
type storeOpened struct {
	Version string    `json:"version"`
	PID     int       `json:"pid"`
	At      time.Time `json:"at"`
}

// WriteStoreOpenedMarker records that this sandboxd opened and migrated its
// store (pkg/daemon calls it right after, before any reconcile, outbox or
// loop starts). The upgrader deletes the marker before it starts a new
// binary; if the new binary then fails and left no marker, nothing past the
// store ran and restoring the backup taken before the swap loses nothing.
// With a marker, boot work may already have reached peers, so the backup is
// never restored (§6.3 step 9), except on a single node whose boot ran
// one-way migrations the previous binary cannot read (oneway.go).
func WriteStoreOpenedMarker(dbPath, version string) error {
	data, err := json.Marshal(storeOpened{Version: version, PID: os.Getpid(), At: time.Now().UTC()})
	if err != nil {
		return err
	}
	return writeFileAtomic(StoreOpenedMarkerPath(dbPath), append(data, '\n'), 0o600)
}

// ResolvePaths reads the node's env files as systemd hands them to
// sandboxd (NodeEnvFiles: envFile, then cluster.env and local.env beside
// it) and returns where everything lives, so the upgrader finds the files
// sandboxd runs. The Terraform bootstrap and Ansible write the Firecracker
// switch and paths to cluster.env only, and Firecracker set up by hand
// keeps them in local.env. In privilege mode split the root helper, not
// sandboxd, runs the VMs, so there the Firecracker switch and paths come
// from the files the helper loads (rootHelperEnvFiles), and local.env is
// not one of them. A value in getenv wins over every file: the operator's
// shell, or sandboxd's own environment when it calls this. On a split node
// that holds for every setting but the Firecracker switch and paths, which
// come from the helper's files alone. A rollout's `sandboxd upgrade node`
// runs with a clean environment (Launch). An env file that
// does not exist is not an error: the defaults are install.sh's. lookCaddy
// finds the caddy binary on PATH, as install.sh does.
func ResolvePaths(envFile string, getenv func(string) string, lookCaddy func() (string, error)) (Paths, error) {
	if envFile == "" {
		envFile = DefaultEnvFile
	}
	env, _, err := readEnvFiles(NodeEnvFiles(envFile))
	if err != nil {
		return Paths{}, err
	}
	// from reads key from proc, else from env, else def. A later file's
	// "KEY=" leaves an empty value, which falls back to def, as in sandboxd.
	from := func(proc func(string) string, env map[string]string) func(key, def string) string {
		return func(key, def string) string {
			if v := strings.TrimSpace(proc(key)); v != "" {
				return v
			}
			if v := strings.TrimSpace(env[key]); v != "" {
				return v
			}
			return def
		}
	}
	get := from(getenv, env)
	dbPath := get("SB_DB_PATH", defaultDBPath)
	toolboxd := get("SB_TOOLBOX_BINARY_PATH", defaultToolboxd)
	// In privilege mode split the upgrade folder is root's own
	// (SB_UPGRADE_STATE_DIR, which install.sh sets): beside the database
	// it would sit in a folder sandboxd's user can write.
	stateDir := get("SB_UPGRADE_STATE_DIR", StateDirFor(dbPath))
	if !filepath.IsAbs(stateDir) {
		return Paths{}, fmt.Errorf("SB_UPGRADE_STATE_DIR=%q: want an absolute path", stateDir)
	}
	p := Paths{
		EnvFile:  envFile,
		NodeJSON: filepath.Join(filepath.Dir(envFile), "node.json"),
		StateDir: filepath.Clean(stateDir),
		DBPath:   dbPath,
		// install.sh puts both binaries in --install-prefix.
		Sandboxd:      filepath.Join(filepath.Dir(toolboxd), "sandboxd"),
		Toolboxd:      toolboxd,
		CgroupRoot:    "/sys/fs/cgroup",
		ProcRoot:      "/proc",
		HealthURL:     "http://127.0.0.1:" + get("SB_API_PORT", "21212") + "/health",
		GatewaySocket: get("SB_EGRESS_GATEWAY_SOCKET", defaultGateway),
		ReleaseURL:    strings.TrimRight(get("SB_RELEASE_URL", DefaultReleaseURL), "/"),
	}
	p.AllowUnsigned = strings.EqualFold(get("SB_UPGRADE_ALLOW_UNSIGNED", ""), "true")
	if strings.EqualFold(get("SB_PRIVILEGE_MODE", ""), "split") {
		p.Split = true
		p.RootdDir = filepath.Clean(get("SB_ROOTD_BIN_DIR", DefaultRootdDir))
	}
	// The switches as the process that runs the VMs reads them, so the
	// upgrader carries the Firecracker files exactly when that process runs
	// them, at the paths it runs them from.
	fcGet := get
	if p.Split {
		helperEnv, _, err := readEnvFiles(rootHelperEnvFiles(envFile))
		if err != nil {
			return Paths{}, err
		}
		// The helper's files only, never this process's environment: the
		// helper runs with its unit's files and nothing else. Who calls this
		// on a split node has some other environment. `sandboxd upgrade
		// recover` runs as sandboxd.service's ExecStartPre and inherits
		// sandboxd's, local.env included; the upgrade that wrote the record
		// ran with a clean one (Launch) or sudo's. With getenv here the two
		// would name other paths, checkRecordPaths would refuse the record,
		// and recovery would leave the files half swapped. Nothing on a
		// split node needs the override: its sandboxd takes no upgrade over
		// the API (install.sh writes SB_REMOTE_UPGRADE=false) and skips boot
		// recovery, and install.sh passes the upgrader no SB_* setting.
		fcGet = from(func(string) string { return "" }, helperEnv)
	}
	offer := runtimeoffer.FromEnv(func(k string) string { return fcGet(k, "") })
	if offer.Firecracker && offer.FirecrackerBackend == runtimeoffer.BackendKVM {
		p.Firecracker = fcGet("SB_FIRECRACKER_BINARY", defaultFirecracker)
		p.Jailer = fcGet("SB_JAILER_BINARY", defaultJailer)
		p.Kernel = fcGet("SB_FIRECRACKER_KERNEL", defaultKernel)
	}
	if !strings.EqualFold(get("SB_ENABLE_CADDY", "true"), "false") {
		p.Caddy = defaultCaddy
		if lookCaddy != nil {
			if c, err := lookCaddy(); err == nil && c != "" {
				p.Caddy = c
			}
		}
		p.Caddyfile = defaultCaddyfile
		// From the env files alone, never this process's environment: the
		// question is what systemd hands sandboxd.
		p.CaddyAdminSocket = adminSocketOf(env["SB_CADDY_ADMIN_URL"])
	}
	return p, nil
}

// NodeEnvFiles are the env files systemd hands sandboxd, in the order it
// loads them, so a key in more than one takes the last file's value:
//
//   - envFile (sandboxd.env), from sandboxd.service's own EnvironmentFile=
//     line (install.sh writes the unit);
//   - cluster.env beside it, from the drop-in
//     /etc/systemd/system/sandboxd.service.d/cluster.conf, which
//     cluster-join.sh and sandboxd init/join write. The Terraform bootstrap
//     and Ansible put their settings, the Firecracker switch and paths
//     among them, in cluster.env only;
//   - local.env beside it, from the drop-in sandboxd.service.d/local.conf.
//     The docs tell operators to keep there the settings install.sh must
//     not rewrite (installer-options.mdx, "Keep your own settings"), and to
//     put Firecracker set up by hand there too.
//
// Why this order: systemd applies a unit's own lines first, then its
// drop-ins sorted by file name, and "cluster.conf" sorts before
// "local.conf" (TestNodeEnvFilesFollowTheDropIns checks the names the
// scripts and docs use). A setting in any other drop-in or file is not
// read here, so the docs ask for Firecracker settings in one of these
// three. On a split node the root helper runs the VMs, and the Firecracker
// settings are the ones it reads: rootHelperEnvFiles.
func NodeEnvFiles(envFile string) []string {
	return []string{envFile, clusterEnvFile(envFile), filepath.Join(filepath.Dir(envFile), "local.env")}
}

// rootHelperEnvFiles are the env files aerolvm-rootd.service loads, in its
// order (install.sh's rootd_unit): sandboxd.env, cluster.env, then
// rootd.env, the helper's own. It has no drop-in, so it never loads
// local.env: on a split node a Firecracker setting kept there reaches
// sandboxd but not the helper that starts the VMs, and the upgrader must
// carry the files the helper runs.
func rootHelperEnvFiles(envFile string) []string {
	return []string{envFile, clusterEnvFile(envFile), filepath.Join(filepath.Dir(envFile), "rootd.env")}
}

// clusterEnvFile is the cluster drop-in's env file beside envFile.
func clusterEnvFile(envFile string) string {
	return filepath.Join(filepath.Dir(envFile), "cluster.env")
}

// readEnvFiles reads files into one map, a later file's value winning, as
// systemd loads them. A file that does not exist is skipped; found lists
// the ones read. Any other error is returned.
func readEnvFiles(files []string) (env map[string]string, found []string, err error) {
	env = map[string]string{}
	for _, path := range files {
		vals, err := readEnvFile(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		maps.Copy(env, vals)
		found = append(found, path)
	}
	return env, found, nil
}

// ReadEnvFile is readEnvFile for the node's other tools, so they read the
// env files exactly as the upgrader (and systemd) does.
func ReadEnvFile(path string) (map[string]string, error) { return readEnvFile(path) }

// readEnvFile parses a systemd EnvironmentFile: KEY=VALUE lines, # and ;
// comments, optional quotes; a later line overrides an earlier one.
func readEnvFile(path string) (map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	vals, err := ParseEnv(raw)
	if err != nil {
		return nil, fmt.Errorf("env file %s: %w", path, err)
	}
	return vals, nil
}

// ParseEnv is readEnvFile for an env file's bytes (one inside a backup
// archive, say).
func ParseEnv(raw []byte) (map[string]string, error) {
	vals := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		k = strings.TrimSpace(k)
		if !ok || k == "" {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		vals[k] = v
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return vals, nil
}
