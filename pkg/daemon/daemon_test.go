package daemon

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/privmode"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
)

// TestShouldStartSSHGateway is the regression guard for cluster-hetero
// UC-43/67: the SSH gateway was gated on IsWorker() only, so the ingress —
// which is where the public :2220 endpoint and wildcard DNS resolve — never
// bound a gateway and every `ssh sandbox.<domain>` got "connection refused".
// The gateway must run on workers AND ingress (and on mixed nodes, which are
// both), but not on a pure server.
func TestShouldStartSSHGateway(t *testing.T) {
	tests := []struct {
		name string
		cfg  config.Config
		want bool
	}{
		{name: "worker_starts", cfg: config.Config{EnableSSHGateway: true, NodeRole: config.NodeRoleWorker}, want: true},
		{name: "ingress_starts", cfg: config.Config{EnableSSHGateway: true, NodeRole: config.NodeRoleIngress}, want: true},
		{name: "server_does_not_start", cfg: config.Config{EnableSSHGateway: true, NodeRole: config.NodeRoleServer}, want: false},
		{name: "mixed_starts", cfg: config.Config{EnableSSHGateway: true, NodeRole: config.NodeRoleMixed}, want: true},
		{name: "empty_role_is_mixed_starts", cfg: config.Config{EnableSSHGateway: true}, want: true},
		{name: "worker_ingress_hybrid_starts", cfg: config.Config{EnableSSHGateway: true, NodeRole: "worker,ingress"}, want: true},
		{name: "disabled_never_starts", cfg: config.Config{EnableSSHGateway: false, NodeRole: config.NodeRoleWorker}, want: false},
		{name: "disabled_ingress_never_starts", cfg: config.Config{EnableSSHGateway: false, NodeRole: config.NodeRoleIngress}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := shouldStartSSHGateway(tt.cfg); got != tt.want {
				t.Fatalf("shouldStartSSHGateway(%+v) = %v, want %v", tt.cfg, got, tt.want)
			}
		})
	}
}

// TestReadBypassMarkerMissingReadsFalse: first boot has no marker file
// — the safer default is "previous run had bypass off", so no rollback
// force-reconcile fires.
func TestReadBypassMarkerMissingReadsFalse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bypass_last_enabled")
	if readBypassMarker(path) {
		t.Fatalf("missing marker read as true; want false")
	}
}

// TestWriteThenReadBypassMarkerRoundTrip: each boolean value written
// must round-trip exactly. The marker is the only source of truth for
// the rollback decision; a flip in storage would silently misfire the
// force-reconcile pass.
func TestWriteThenReadBypassMarkerRoundTrip(t *testing.T) {
	for _, want := range []bool{true, false} {
		path := filepath.Join(t.TempDir(), "bypass_last_enabled")
		if err := writeBypassMarker(path, want); err != nil {
			t.Fatalf("writeBypassMarker(%v): %v", want, err)
		}
		if got := readBypassMarker(path); got != want {
			t.Fatalf("readBypassMarker = %v, want %v", got, want)
		}
	}
}

// TestWriteBypassMarkerOverwritesPriorValue: a write must replace any
// existing content. Operator toggling true→false→true must not leave
// stale state behind.
func TestWriteBypassMarkerOverwritesPriorValue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bypass_last_enabled")
	if err := writeBypassMarker(path, true); err != nil {
		t.Fatalf("first write: %v", err)
	}
	if err := writeBypassMarker(path, false); err != nil {
		t.Fatalf("second write: %v", err)
	}
	if readBypassMarker(path) {
		t.Fatalf("read after true→false write reports true; rollback would not fire on subsequent flip")
	}
}

// TestWriteBypassMarkerAtomicViaTmpRename: the tmp-then-rename pattern
// must not leak the .tmp file on success — otherwise the next boot's
// `cat ${dir}/bypass_last_enabled.tmp` could mislead an operator.
func TestWriteBypassMarkerAtomicViaTmpRename(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bypass_last_enabled")
	if err := writeBypassMarker(path, true); err != nil {
		t.Fatalf("writeBypassMarker: %v", err)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("stat .tmp after success: err=%v (want IsNotExist)", err)
	}
}

// TestReadBypassMarkerTrimsTrailingNewline: writeBypassMarker appends
// a newline so an operator's `cat` is readable. readBypassMarker must
// tolerate that newline (and any incidental surrounding whitespace —
// e.g. if an operator hand-edits the marker for testing).
func TestReadBypassMarkerTrimsTrailingNewline(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bypass_last_enabled")
	cases := []struct {
		name    string
		content string
		want    bool
	}{
		{"newline_terminated_true", "true\n", true},
		{"untrimmed_true_with_spaces", " true \n", true},
		{"tab_padded_true", "\ttrue\t\n", true},
		{"plain_false_no_newline", "false", false},
		{"empty_file_reads_false", "", false},
		{"junk_value_reads_false", "yes\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(tc.content), 0o644); err != nil {
				t.Fatalf("seed marker: %v", err)
			}
			if got := readBypassMarker(path); got != tc.want {
				t.Fatalf("readBypassMarker(%q) = %v, want %v", tc.content, got, tc.want)
			}
		})
	}
}

// TestHostPrivilegeMode: the privilege mode a node's capacity reports for
// `aerolvm get nodes` (plan §11) names the three as `aerolvm k8s verify`
// does: pod mode is "pod" whatever SB_PRIVILEGE_MODE says, and a Config that
// skipped Load reads as single, as an absent setting does.
func TestHostPrivilegeMode(t *testing.T) {
	for _, tc := range []struct {
		cfg  config.Config
		want string
	}{
		{config.Config{}, "single"},
		{config.Config{PrivilegeMode: privmode.Single}, "single"},
		{config.Config{PrivilegeMode: privmode.Split, ContainerEngine: models.ContainerEngineContainerd}, "split"},
		{config.Config{PrivilegeMode: privmode.Split, ContainerEngine: models.ContainerEngineKubepod}, "pod"},
		{config.Config{ContainerEngine: models.ContainerEngineKubepod}, "pod"},
	} {
		if got := hostPrivilegeMode(tc.cfg); got != tc.want {
			t.Errorf("hostPrivilegeMode(engine %q, mode %q) = %q, want %q", tc.cfg.ContainerEngine, tc.cfg.PrivilegeMode, got, tc.want)
		}
	}
}

// TestAdvertiseHost: what the node's capacity says about it is set at
// start, the privilege mode among it (plan §11): without it every node
// shows "-" in `aerolvm get nodes`. Runtimes listed but switched off come
// back for the start warning.
func TestAdvertiseHost(t *testing.T) {
	cfg := config.Config{PrivilegeMode: privmode.Split, ContainerEngine: models.ContainerEngineContainerd,
		HostSupportedRuntimes: []string{models.RuntimeDocker, models.RuntimeWasm}, EnableFirecracker: true,
		NodeLabels: map[string]string{"zone": "z-a"}}
	host := capacity.HostInfo{CPUCores: 4}
	off := advertiseHost(cfg, &host)
	if host.PrivilegeMode != "split" || host.CPUCores != 4 || host.Labels["zone"] != "z-a" ||
		strings.Join(host.SupportedRuntimes, ",") != "docker,firecracker" || strings.Join(off, ",") != "wasm" ||
		host.ConfidentialGuests || host.SealedEnv {
		t.Fatalf("host = %+v, switched off %v", host, off)
	}
}

// TestWarnSwitchedOffRuntimes: one warning naming the dropped runtimes and
// the switches, and nothing when none were dropped.
func TestWarnSwitchedOffRuntimes(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	warnSwitchedOffRuntimes(logger, nil)
	warnSwitchedOffRuntimes(nil, []string{models.RuntimeFirecracker})
	if buf.Len() != 0 {
		t.Fatalf("logged with nothing dropped or no logger: %s", buf.String())
	}
	warnSwitchedOffRuntimes(logger, []string{models.RuntimeFirecracker, models.RuntimeWasm})
	out := buf.String()
	if strings.Count(out, "level=WARN") != 1 || !strings.Contains(out, "runtimes=firecracker,wasm") || !strings.Contains(out, "SB_ENABLE_FIRECRACKER") {
		t.Fatalf("warning = %q", out)
	}
}

// TestWarnEdgeHostZones (#2207): a shared cloud zone and a customer's own
// zone each warn once at start, naming the zones; no zones and no logger
// stay quiet.
func TestWarnEdgeHostZones(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	warnEdgeHostZones(logger, config.Config{})
	warnEdgeHostZones(nil, config.Config{ClusterEdgeHostZones: []string{"lb.bank.example.com"}})
	if buf.Len() != 0 {
		t.Fatalf("logged with no zones or no logger: %s", buf.String())
	}
	warnEdgeHostZones(logger, config.Config{ClusterEdgeHostZones: []string{"elb.us-east-1.amazonaws.com", "elb.eu-west-1.amazonaws.com"}, ClusterEdgeAllowSharedCloudZone: true})
	out := buf.String()
	if strings.Count(out, "level=WARN") != 1 || !strings.Contains(out, "zones=elb.us-east-1.amazonaws.com,elb.eu-west-1.amazonaws.com") ||
		!strings.Contains(out, "SB_CLUSTER_EDGE_ALLOW_SHARED_CLOUD_ZONE=true") || !strings.Contains(out, "the only guard") {
		t.Fatalf("shared zone warning = %q", out)
	}
	buf.Reset()
	warnEdgeHostZones(logger, config.Config{ClusterEdgeHostZones: []string{"lb.bank.example.com"}})
	out = buf.String()
	if strings.Count(out, "level=WARN") != 1 || !strings.Contains(out, "zones=lb.bank.example.com") || !strings.Contains(out, "pointed somewhere else after the check") {
		t.Fatalf("own zone warning = %q", out)
	}
	buf.Reset()
	warnEdgeHostZones(logger, config.Config{ClusterEdgeHostZones: []string{"lb.bank.example.com", "elb.us-east-1.amazonaws.com"}, ClusterEdgeAllowSharedCloudZone: true})
	if out := buf.String(); strings.Count(out, "level=WARN") != 2 {
		t.Fatalf("both kinds: %q, want two warnings", out)
	}
}

// TestWarnSharedRingLab: a lab's orchestrator node on one shared ring
// warns once at start; a control node, a single node and no logger stay
// quiet.
func TestWarnSharedRingLab(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	lab := config.Config{EnableCluster: true, NodeRole: config.NodeRoleMixed, ClusterLinkListenAddr: "127.0.0.1:7443", ClusterInsecureSharedRing: true}
	control := lab
	control.ClusterInsecureSharedRing = false
	warnSharedRingLab(logger, control)
	warnSharedRingLab(logger, config.Config{})
	warnSharedRingLab(nil, lab)
	if buf.Len() != 0 {
		t.Fatalf("logged for a control node, a single node or no logger: %s", buf.String())
	}
	warnSharedRingLab(logger, lab)
	out := buf.String()
	if strings.Count(out, "level=WARN") != 1 || !strings.Contains(out, "LAB ONLY") || !strings.Contains(out, "key_ring=insecure-shared") {
		t.Fatalf("warning = %q", out)
	}
}

// TestWarnNoRolePinsLab: a remote node on the lab no-pins switch warns
// once at start; a pinned node, a single node and no logger stay quiet.
func TestWarnNoRolePinsLab(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	lab := config.Config{EnableCluster: true, NodeRole: config.NodeRoleWorker, ClusterOrchestratorRemote: true, ClusterInsecureNoRolePins: true}
	pinned := lab
	pinned.ClusterInsecureNoRolePins, pinned.ClusterExternalCA, pinned.ClusterCAPinsFile = false, true, "/etc/sandboxd/ca-pins.json"
	warnNoRolePinsLab(logger, pinned)
	warnNoRolePinsLab(logger, config.Config{})
	warnNoRolePinsLab(nil, lab)
	if buf.Len() != 0 {
		t.Fatalf("logged for a pinned node, a single node or no logger: %s", buf.String())
	}
	warnNoRolePinsLab(logger, lab)
	out := buf.String()
	if strings.Count(out, "level=WARN") != 1 || !strings.Contains(out, "LAB ONLY: SB_CLUSTER_INSECURE_NO_ROLE_PINS=true") || !strings.Contains(out, "role_pins=insecure-none") {
		t.Fatalf("warning = %q", out)
	}
}
