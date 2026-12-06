package kubepod

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/rootpolicy"
	"github.com/aerol-ai/microvm/pkg/models"
)

func testConfig(t *testing.T) Config {
	return Config{
		Namespace:         "aerolvm-sandboxes",
		WorkerID:          "worker-0",
		RuntimeClasses:    map[string]string{models.RuntimeGvisor: "gvisor", models.RuntimeDocker: "runc"},
		DefaultRuntime:    models.RuntimeGvisor,
		ToolboxImage:      "ghcr.io/aerol-ai/aerolvm:test",
		SpecDir:           t.TempDir(),
		StartTimeout:      2 * time.Second,
		StopTimeout:       2 * time.Second,
		WorkerCAConfigMap: "aerolvm-worker-ca",
		ClientCertificate: func() (*tls.Certificate, error) { return &tls.Certificate{}, nil },
	}
}

// newTestDriver is a driver on the fake API server whose hand-over to the
// pod is a recorder: these tests run no toolboxd. podlink_test.go uses the
// real hand-over against a fake toolboxd.
func newTestDriver(t *testing.T, f *fakeAPI, edit func(*Config)) *Driver {
	t.Helper()
	cfg := testConfig(t)
	if edit != nil {
		edit(&cfg)
	}
	d, err := New(cfg, f.client(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	d.pollMin, d.pollMax = time.Millisecond, 5*time.Millisecond
	d.listenWait = time.Second
	d.handOverFn = func(context.Context, *Pod, string, string, string, map[string]string) error { return nil }
	return d
}

func TestNewChecksConfig(t *testing.T) {
	notADir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notADir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		edit func(*Config)
		want string
	}{
		{"no namespace", func(c *Config) { c.Namespace = "" }, "namespace"},
		{"bad namespace", func(c *Config) { c.Namespace = "Sandboxes" }, "namespace"},
		{"no worker", func(c *Config) { c.WorkerID = " " }, "worker ID"},
		{"worker too long", func(c *Config) { c.WorkerID = strings.Repeat("w", 64) }, "worker ID"},
		{"worker bad char", func(c *Config) { c.WorkerID = "node:1" }, "worker ID"},
		{"no runtimes", func(c *Config) { c.RuntimeClasses = nil }, "no runtime is offered"},
		{"empty runtime name", func(c *Config) { c.RuntimeClasses = map[string]string{" ": "gvisor"} }, "empty"},
		{"bad class", func(c *Config) { c.RuntimeClasses = map[string]string{"gvisor": "G_visor"} }, "not a RuntimeClass name"},
		{"empty class", func(c *Config) { c.RuntimeClasses = map[string]string{"gvisor": ""} }, "not a RuntimeClass name"},
		{"default not offered", func(c *Config) { c.DefaultRuntime = "kata" }, "default runtime \"kata\""},
		{"no default of two", func(c *Config) { c.DefaultRuntime = "" }, "default runtime \"\""},
		{"no toolbox image", func(c *Config) { c.ToolboxImage = " " }, "toolbox image"},
		{"relative toolbox path", func(c *Config) { c.ToolboxPath = "toolboxd" }, "absolute"},
		{"bad port", func(c *Config) { c.ToolboxPort = 70000 }, "out of range"},
		{"relative spec dir", func(c *Config) { c.SpecDir = "specs" }, "absolute"},
		{"spec dir under a file", func(c *Config) { c.SpecDir = filepath.Join(notADir, "specs") }, "spec folder"},
		{"no worker CA ConfigMap", func(c *Config) { c.WorkerCAConfigMap = "" }, "worker CA ConfigMap"},
		{"bad worker CA ConfigMap", func(c *Config) { c.WorkerCAConfigMap = "CA_map" }, "worker CA ConfigMap"},
		{"no worker certificate", func(c *Config) { c.ClientCertificate = nil }, "node certificate"},
		{"adopt port out of range", func(c *Config) { c.AdoptPort = 70000 }, "adopt port"},
		{"adopt port is the toolbox port", func(c *Config) { c.AdoptPort = 2280 }, "adopt port"},
		{"zone too long", func(c *Config) { c.Zone = strings.Repeat("z", 64) }, "zone"},
		{"zone not a label value", func(c *Config) { c.Zone = "eu west/1a" }, "zone"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig(t)
			tc.edit(&cfg)
			_, err := New(cfg, NewClient("https://example.invalid", nil, nil), nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("New = %v, want an error with %q", err, tc.want)
			}
		})
	}
	if _, err := New(testConfig(t), nil, nil); err == nil {
		t.Fatal("New without a client: want an error")
	}
}

func TestNewDefaults(t *testing.T) {
	cfg := testConfig(t)
	cfg.RuntimeClasses = map[string]string{" gvisor ": " gvisor "}
	cfg.DefaultRuntime = ""
	cfg.StartTimeout, cfg.StopTimeout = 0, 0
	cfg.StopGrace = 100 * time.Millisecond
	d, err := New(cfg, NewClient("https://example.invalid", nil, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	got := d.cfg
	if got.DefaultRuntime != "gvisor" || got.RuntimeClasses["gvisor"] != "gvisor" {
		t.Errorf("one runtime offered: default = %q, classes = %v", got.DefaultRuntime, got.RuntimeClasses)
	}
	if got.ToolboxPath != defaultToolboxPath || got.ToolboxPort != defaultToolboxPort {
		t.Errorf("toolbox = %s:%d", got.ToolboxPath, got.ToolboxPort)
	}
	if got.StartTimeout != defaultStartTimeout || got.StopTimeout != defaultStopTimeout {
		t.Errorf("timeouts = %v, %v", got.StartTimeout, got.StopTimeout)
	}
	if got.StopGrace != time.Second {
		t.Errorf("grace under a second = %v, want raised to 1s", got.StopGrace)
	}
	cfg.StopGrace = 0
	d, _ = New(cfg, NewClient("https://example.invalid", nil, nil), nil)
	if d.cfg.StopGrace != defaultStopGrace {
		t.Errorf("default grace = %v", d.cfg.StopGrace)
	}
}

func TestRenderPodShape(t *testing.T) {
	d := newTestDriver(t, newFakeAPI(t), nil)
	p, err := d.renderPod(models.CreateSandboxRequest{
		Image: " python:3.12 ", CPU: 1.5, MemoryMB: 512, DiskGB: 4,
		ContainerCommand: []string{"sleep", "infinity"},
	}, "sb-0011223344556677")
	if err != nil {
		t.Fatal(err)
	}
	m := p.Metadata
	if m.Name != "sb-0011223344556677-0" || m.Namespace != "aerolvm-sandboxes" || p.Spec.Hostname != "sb-0011223344556677" {
		t.Errorf("name = %s/%s, hostname %q", m.Namespace, m.Name, p.Spec.Hostname)
	}
	wantLabels := map[string]string{
		LabelName: "aerolvm", LabelComponent: "sandbox", LabelManagedBy: "aerolvm-worker", LabelWorker: "worker-0",
	}
	if !reflect.DeepEqual(m.Labels, wantLabels) {
		t.Errorf("labels = %v", m.Labels)
	}
	if m.Annotations[AnnotationSandboxID] != "sb-0011223344556677" || m.Annotations[AnnotationRuntime] != "gvisor" {
		t.Errorf("annotations = %v", m.Annotations)
	}
	s := p.Spec
	if s.RuntimeClassName != "gvisor" || s.RestartPolicy != "Never" {
		t.Errorf("class = %q, restart = %q", s.RuntimeClassName, s.RestartPolicy)
	}
	if s.AutomountServiceAccountToken == nil || *s.AutomountServiceAccountToken {
		t.Error("service account token must be off")
	}
	if s.EnableServiceLinks == nil || *s.EnableServiceLinks {
		t.Error("service links must be off")
	}
	if s.TerminationGracePeriodSeconds == nil || *s.TerminationGracePeriodSeconds != 10 {
		t.Errorf("grace = %v", s.TerminationGracePeriodSeconds)
	}
	if s.SecurityContext == nil || s.SecurityContext.SeccompProfile.Type != "RuntimeDefault" {
		t.Error("seccomp must be RuntimeDefault")
	}
	wantVolumes := []Volume{
		{Name: toolboxVolume, EmptyDir: &EmptyDir{SizeLimit: toolboxVolumeLimit}},
		{Name: workerCAVolume, ConfigMap: &ConfigMapVolume{Name: "aerolvm-worker-ca", Items: []KeyToPath{{Key: "ca.crt", Path: "ca.crt"}}, DefaultMode: int32Ptr(0o444)}},
		{Name: tokenVolume, Projected: &ProjectedVolume{
			Sources:     []ProjectedSource{{ServiceAccountToken: &ServiceAccountTokenProjection{Audience: "aerolvm-adopt", ExpirationSeconds: int64Ptr(600), Path: "token"}}},
			DefaultMode: int32Ptr(0o444),
		}},
	}
	if !reflect.DeepEqual(s.Volumes, wantVolumes) {
		got, _ := json.Marshal(s.Volumes)
		t.Errorf("volumes = %s: want toolboxd's emptyDir, the worker CA ConfigMap and the pod-bound token", got)
	}

	if len(s.InitContainers) != 1 {
		t.Fatalf("init containers = %d", len(s.InitContainers))
	}
	ic := s.InitContainers[0]
	if ic.Image != "ghcr.io/aerol-ai/aerolvm:test" || !reflect.DeepEqual(ic.Command, []string{defaultToolboxPath, "--install-to", toolboxBinary}) {
		t.Errorf("init = %s %v", ic.Image, ic.Command)
	}
	isc := ic.SecurityContext
	if *isc.RunAsNonRoot != true || *isc.RunAsUser != nobodyUID || *isc.ReadOnlyRootFilesystem != true ||
		*isc.AllowPrivilegeEscalation || *isc.Privileged || !reflect.DeepEqual(isc.Capabilities.Drop, []string{"ALL"}) {
		t.Errorf("init security = %+v", isc)
	}
	if !reflect.DeepEqual(ic.Resources.Requests, ic.Resources.Limits) {
		t.Errorf("init requests %v != limits %v", ic.Resources.Requests, ic.Resources.Limits)
	}

	if len(s.Containers) != 1 {
		t.Fatalf("containers = %d", len(s.Containers))
	}
	c := s.Containers[0]
	if c.Image != "python:3.12" || !reflect.DeepEqual(c.Command, []string{toolboxBinary}) || !reflect.DeepEqual(c.Args, []string{"sleep", "infinity"}) {
		t.Errorf("sandbox = %s %v %v", c.Image, c.Command, c.Args)
	}
	// Every SB_POD_* value toolboxd reads is set by the spec, so the image's
	// own ENV cannot choose one; nothing secret is among them.
	wantEnv := []EnvVar{
		{Name: "SB_SANDBOX_ID", Value: "sb-0011223344556677"},
		{Name: "SB_POD_MODE", Value: "1"},
		{Name: "SB_POD_WORKER", Value: "worker-0"},
		{Name: "SB_POD_ADOPT_PORT", Value: "2281"},
	}
	if !reflect.DeepEqual(c.Env, wantEnv) {
		t.Errorf("env = %v, want %v", c.Env, wantEnv)
	}
	want := map[string]string{"cpu": "1500m", "memory": "512Mi", "ephemeral-storage": "4Gi"}
	if !reflect.DeepEqual(c.Resources.Limits, want) || !reflect.DeepEqual(c.Resources.Requests, want) {
		t.Errorf("resources = %+v, want requests = limits = %v", c.Resources, want)
	}
	wantMounts := []VolumeMount{
		{Name: toolboxVolume, MountPath: toolboxMountDir, ReadOnly: true},
		{Name: workerCAVolume, MountPath: "/aerolvm/worker-ca", ReadOnly: true},
		{Name: tokenVolume, MountPath: "/aerolvm/adopt-token", ReadOnly: true},
	}
	if !reflect.DeepEqual(c.VolumeMounts, wantMounts) {
		t.Errorf("sandbox mounts = %+v: want all three read-only at the fixed paths", c.VolumeMounts)
	}
	sc := c.SecurityContext
	if *sc.Privileged || *sc.AllowPrivilegeEscalation || !reflect.DeepEqual(sc.Capabilities.Drop, []string{"ALL"}) || sc.RunAsNonRoot != nil {
		t.Errorf("sandbox security = %+v", sc)
	}
	// An allow-list: the default install's sandbox set, every entry of
	// which Pod Security "baseline" allows a pod to add.
	baselineAllowed := map[string]bool{
		"AUDIT_WRITE": true, "CHOWN": true, "DAC_OVERRIDE": true, "FOWNER": true, "FSETID": true, "KILL": true, "MKNOD": true,
		"NET_BIND_SERVICE": true, "SETFCAP": true, "SETGID": true, "SETPCAP": true, "SETUID": true, "SYS_CHROOT": true,
	}
	if len(sc.Capabilities.Add) != len(rootpolicy.SandboxCapabilities()) {
		t.Errorf("added %v, want the sandbox set %v", sc.Capabilities.Add, rootpolicy.SandboxCapabilities())
	}
	for _, capName := range sc.Capabilities.Add {
		if !baselineAllowed[capName] {
			t.Errorf("adds %s, which Pod Security baseline refuses", capName)
		}
		if capName == "NET_RAW" {
			t.Error("adds NET_RAW")
		}
	}

	raw, _ := json.Marshal(p)
	for _, banned := range []string{"hostPath", "hostNetwork", "hostPID", "hostIPC", "serviceAccountName", `"privileged":true`} {
		if strings.Contains(string(raw), banned) {
			t.Errorf("pod JSON has %s", banned)
		}
	}
}

func TestRenderPodChoices(t *testing.T) {
	d := newTestDriver(t, newFakeAPI(t), func(c *Config) {
		c.ToolboxPort = 3390
		c.ToolboxPath = "/toolboxd"
	})
	p, err := d.renderPod(models.CreateSandboxRequest{Image: "alpine", Runtime: models.RuntimeDocker, CPU: 0.0001}, "Sb_Custom")
	if err != nil {
		t.Fatal(err)
	}
	if p.Spec.RuntimeClassName != "runc" || p.Metadata.Annotations[AnnotationRuntime] != models.RuntimeDocker {
		t.Errorf("class = %q", p.Spec.RuntimeClassName)
	}
	if p.Metadata.Name != podName("Sb_Custom") || p.Metadata.Annotations[AnnotationSandboxID] != "Sb_Custom" {
		t.Errorf("name = %q, id = %q", p.Metadata.Name, p.Metadata.Annotations[AnnotationSandboxID])
	}
	c := p.Spec.Containers[0]
	if c.Resources.Limits["cpu"] != "1m" || c.Resources.Limits["memory"] != "1024Mi" {
		t.Errorf("limits = %v: want the smallest CPU and the default memory", c.Resources.Limits)
	}
	if _, ok := c.Resources.Limits["ephemeral-storage"]; ok {
		t.Error("no disk size asked: no ephemeral-storage limit")
	}
	if c.Args != nil {
		t.Errorf("args = %v, want none", c.Args)
	}
	if !reflect.DeepEqual(c.Env[len(c.Env)-1], EnvVar{Name: "SB_TOOLBOX_PORT", Value: "3390"}) {
		t.Errorf("env = %v", c.Env)
	}
	if p.Spec.InitContainers[0].Command[0] != "/toolboxd" {
		t.Errorf("init command = %v", p.Spec.InitContainers[0].Command)
	}
	if got := cpuQuantity(0); got != "1000m" {
		t.Errorf("cpuQuantity(0) = %s, want the default", got)
	}
}

func TestRenderPodRefuses(t *testing.T) {
	d := newTestDriver(t, newFakeAPI(t), nil)
	cases := []struct {
		name string
		req  models.CreateSandboxRequest
		want error
		text string
	}{
		{"gpus", models.CreateSandboxRequest{Image: "alpine", GPUs: &models.GPURequest{}}, ErrGPUsNotSupported, ""},
		{"registry", models.CreateSandboxRequest{Image: "alpine", Registry: &models.RegistryAuth{}}, ErrRegistryAuthNotSupported, ""},
		{"no image", models.CreateSandboxRequest{Image: " "}, nil, "image is required"},
		{"not offered", models.CreateSandboxRequest{Image: "alpine", Runtime: models.RuntimeKata}, ErrRuntimeNotOffered, "offered: docker, gvisor"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := d.renderPod(tc.req, "sb-0011223344556677")
			if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) || !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("renderPod = %v, want %v with %q", err, tc.want, tc.text)
			}
		})
	}
}

func TestPodName(t *testing.T) {
	if got := podName("sb-0011223344556677"); got != "sb-0011223344556677-0" {
		t.Errorf("a generated ID's pod name is the ID and -0, got %q", got)
	}
	odd := []string{"Sb-Upper", "sb_under", strings.Repeat("a", 64), "-lead", "trail-"}
	seen := map[string]bool{}
	for _, id := range odd {
		name := podName(id)
		if !strings.HasPrefix(name, hashedNamePrefix) || len(name) > 63 || !dnsLabel.MatchString(name) {
			t.Errorf("podName(%q) = %q: want a hashed DNS label", id, name)
		}
		if podName(id) != name {
			t.Errorf("podName(%q) is not stable", id)
		}
		if seen[name] {
			t.Errorf("podName(%q) = %q collides", id, name)
		}
		seen[name] = true
	}
}

// M4 PR 10: a worker with a zone pins every pod it makes to machines of that
// zone (required node affinity on the well-known label), its sandboxes and
// its parked pods alike; with no zone the pod has no affinity at all.
func TestRenderPodPinsTheWorkersZone(t *testing.T) {
	req := models.CreateSandboxRequest{Image: "python:3.12", CPU: 1, MemoryMB: 512}
	for _, zone := range []string{"", " eu-west-1a "} {
		f := newFakeAPI(t)
		d := newTestDriver(t, f, func(c *Config) { c.Zone = zone })
		for _, id := range []string{testID, ""} {
			p, err := d.render(req, id, "some-pod")
			if err != nil {
				t.Fatal(err)
			}
			if zone == "" {
				if p.Spec.Affinity != nil {
					t.Fatalf("no zone: affinity %+v", p.Spec.Affinity)
				}
				continue
			}
			a := p.Spec.Affinity
			if a == nil || a.NodeAffinity == nil || a.NodeAffinity.Required == nil || len(a.NodeAffinity.Required.Terms) != 1 {
				t.Fatalf("zone %q, sandbox %q: affinity %+v", zone, id, a)
			}
			want := NodeSelectorRequirement{Key: "topology.kubernetes.io/zone", Operator: "In", Values: []string{"eu-west-1a"}}
			got := a.NodeAffinity.Required.Terms[0].MatchExpressions
			if len(got) != 1 || got[0].Key != want.Key || got[0].Operator != want.Operator || len(got[0].Values) != 1 || got[0].Values[0] != want.Values[0] {
				t.Fatalf("zone term = %+v, want %+v", got, want)
			}
		}
	}
}
