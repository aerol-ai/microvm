package daemon

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/egress/gatewayd"
	"github.com/aerol-ai/microvm/internal/egress/operator"
	"github.com/aerol-ai/microvm/internal/version"
)

// mountsOf is a container's volume mounts, by name, as name:path:readOnly.
func mountsOf(t *testing.T, spec map[string]any, container string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, c := range spec["containers"].([]any) {
		cm := c.(map[string]any)
		if cm["name"] != container {
			continue
		}
		ms, _ := cm["volumeMounts"].([]any)
		for _, m := range ms {
			mm := m.(map[string]any)
			out[mm["name"].(string)] = fmt.Sprintf("%v:%v", mm["mountPath"], mm["readOnly"] == true)
		}
	}
	return out
}

// volumeOf is the worker pod's volume of that name, or nil.
func volumeOf(spec map[string]any, name string) map[string]any {
	vols, _ := spec["volumes"].([]any)
	for _, v := range vols {
		if vm, _ := v.(map[string]any); vm["name"] == name {
			return vm
		}
	}
	return nil
}

// The egress operator file (podMode.egressOperatorFile) reaches both
// readers: a ConfigMap next to the worker, mounted read only in sandboxd
// and in the egress gateway, each told where by SB_EGRESS_OPERATOR_FILE,
// in single and cluster mode. The file is one both validate, and with
// internal_zone.pod_mode the gateway opens the zone to sandbox pods.
// Without the value nothing of it is rendered.
func TestChartPodModeEgressOperatorFile(t *testing.T) {
	helm := chartHelm(t)
	const path = "/etc/aerolvm/egress-operator/operator.yaml"
	file := []string{"--set", "podMode.egressOperatorFile.version=1",
		"--set", "podMode.egressOperatorFile.internal_zone.cidrs={10.20.0.0/16}",
		"--set", "podMode.egressOperatorFile.internal_zone.suffixes={corp.example}",
		"--set", "podMode.egressOperatorFile.internal_zone.pod_mode=true"}
	for _, tc := range []struct {
		name, ns string
		flags    []string
		load     func(t *testing.T, out string) (config.Config, error)
	}{
		{"single", "aerolvm-system", podFlags, func(t *testing.T, out string) (config.Config, error) { return podEnvLoad(t, out, nil) }},
		{"cluster", "aerolvm-workers", podClusterFlags, podClusterEnvLoad},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChart(helm, append(slices.Clone(tc.flags), file...)...)
			if err != nil {
				t.Fatal(err)
			}
			cm := chartObject(chartDocs(t, out), "ConfigMap", "t-egress-operator")
			if cm == nil || dig(cm, "metadata")["namespace"] != tc.ns {
				t.Fatalf("operator file ConfigMap %v, want one in %s", cm, tc.ns)
			}
			raw, _ := dig(cm, "data")["operator.yaml"].(string)
			op, err := operator.Parse([]byte(raw))
			if err != nil {
				t.Fatalf("the rendered file does not validate: %v\n%s", err, raw)
			}
			if g := op.PodGuard(); !g.Strict || !g.ZoneInStrict || g.Zone == nil {
				t.Fatalf("the gateway's guard for pods does not open the zone: %+v\n%s", g, raw)
			}
			spec := workerSpec(t, out)
			vol := volumeOf(spec, "egress-operator")
			if vol == nil || dig(vol, "configMap")["name"] != "t-egress-operator" || dig(vol, "configMap")["optional"] != nil {
				t.Fatalf("operator file volume %v", vol)
			}
			for _, c := range []string{"agent", "egress"} {
				if got := mountsOf(t, spec, c)["egress-operator"]; got != "/etc/aerolvm/egress-operator:true" {
					t.Errorf("%s mounts the file at %q, want read only", c, got)
				}
				if got := workerEnv(t, out, c)["SB_EGRESS_OPERATOR_FILE"]; got != path {
					t.Errorf("%s SB_EGRESS_OPERATOR_FILE = %q", c, got)
				}
			}
			cfg, err := tc.load(t, out)
			if err != nil || cfg.EgressOperatorFile != path {
				t.Fatalf("sandboxd: file %q, %v", cfg.EgressOperatorFile, err)
			}
			for k, v := range workerEnv(t, out, "egress") {
				t.Setenv(k, strings.ReplaceAll(v, "$(POD_IP)", "10.244.1.7"))
			}
			if g, err := gatewayd.FromEnv(); err != nil || g.OperatorFile != path {
				t.Fatalf("gateway: file %q, %v", g.OperatorFile, err)
			}
		})
	}

	t.Run("not set: nothing", func(t *testing.T) {
		out, err := renderChart(helm, podFlags...)
		if err != nil {
			t.Fatal(err)
		}
		spec := workerSpec(t, out)
		if chartObject(chartDocs(t, out), "ConfigMap", "t-egress-operator") != nil || volumeOf(spec, "egress-operator") != nil ||
			strings.Contains(out, "SB_EGRESS_OPERATOR_FILE") {
			t.Fatal("an operator file was rendered with none set")
		}
	})

	for _, r := range []struct {
		name  string
		flags []string
		want  string
	}{
		{"another version", []string{"--set", "podMode.egressOperatorFile.version=2"}, "podMode.egressOperatorFile.version is 1"},
		{"no version", []string{"--set", "podMode.egressOperatorFile.default_policy.mode=open"}, "podMode.egressOperatorFile.version is 1"},
		{"a credentials file", []string{"--set", "podMode.egressOperatorFile.version=1",
			"--set", "podMode.egressOperatorFile.upstream_proxy.url=http://proxy.corp:3128",
			"--set", "podMode.egressOperatorFile.upstream_proxy.auth_file=/etc/proxy/auth"}, "upstream_proxy.auth_file"},
		{"not a map", []string{"--set", "podMode.egressOperatorFile=version: 1"}, "egress operator file's contents as a map"},
		{"set through extraEnv", []string{"--set", "worker.extraEnv.SB_EGRESS_OPERATOR_FILE=/etc/x"}, "set podMode.egressOperatorFile"},
	} {
		t.Run("refused: "+r.name, func(t *testing.T) {
			if _, err := renderChart(helm, append(slices.Clone(podFlags), r.flags...)...); err == nil || !strings.Contains(err.Error(), r.want) {
				t.Fatalf("err = %v, want %q", err, r.want)
			}
		})
	}
}

// Where sandbox pods run (podMode.sandboxPods) is what sandboxd reads, in
// single and cluster mode, and the toolbox image follows the worker's own
// version unless one is set.
func TestChartPodModeSandboxPods(t *testing.T) {
	helm := chartHelm(t)
	place := []string{"--set", "podMode.sandboxPods.nodeSelector.aerolvm\\.io/pool=sandboxes",
		"--set", "podMode.sandboxPods.tolerations[0].key=aerolvm.io/sandboxes",
		"--set", "podMode.sandboxPods.tolerations[0].operator=Exists",
		"--set", "podMode.sandboxPods.tolerations[0].effect=NoSchedule"}
	for _, tc := range []struct {
		name  string
		flags []string
		load  func(t *testing.T, out string) (config.Config, error)
	}{
		{"single", podFlags, func(t *testing.T, out string) (config.Config, error) { return podEnvLoad(t, out, nil) }},
		{"cluster", podClusterFlags, podClusterEnvLoad},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChart(helm, append(slices.Clone(tc.flags), place...)...)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := tc.load(t, out)
			if err != nil {
				t.Fatal(err)
			}
			k := cfg.Kubepod
			want := config.KubepodToleration{Key: "aerolvm.io/sandboxes", Operator: "Exists", Effect: "NoSchedule"}
			if k.SandboxNodeSelector["aerolvm.io/pool"] != "sandboxes" || len(k.SandboxNodeSelector) != 1 ||
				len(k.SandboxTolerations) != 1 || k.SandboxTolerations[0] != want {
				t.Fatalf("sandbox pods: selector %v, tolerations %+v", k.SandboxNodeSelector, k.SandboxTolerations)
			}
			if workerEnv(t, out, "agent")["SB_KUBEPOD_TOOLBOX_FOLLOW_VERSION"] != "true" {
				t.Fatal("the default toolbox image does not follow the worker's version")
			}
		})
	}
	t.Run("defaults: any machine", func(t *testing.T) {
		out, err := renderChart(helm, podFlags...)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, "SB_KUBEPOD_SANDBOX_NODE_SELECTOR") || strings.Contains(out, "SB_KUBEPOD_SANDBOX_TOLERATIONS") {
			t.Fatal("placement rendered with none set")
		}
	})
	// Review P2-R3: a release's chart names the image by tag and digest
	// (image.digests), and the worker's toolbox env comes from the same
	// helper. Kept as it is while the worker runs the chart's release; after
	// an in-place upgrade (a new image, the same env), new sandbox pods get
	// the new release's toolboxd, not the old digest.
	t.Run("a release chart's toolbox follows an in-place upgrade", func(t *testing.T) {
		digest := "sha256:" + strings.Repeat("a", 64)
		out, err := renderChart(helm, append(slices.Clone(podFlags), "--set", "image.digests.aerolvm="+digest)...)
		if err != nil {
			t.Fatal(err)
		}
		env := workerEnv(t, out, "agent")
		img := env["SB_KUBEPOD_TOOLBOX_IMAGE"]
		tag := strings.TrimSuffix(strings.TrimPrefix(img, "ghcr.io/aerol-ai/aerolvm:"), "@"+digest)
		if !strings.HasSuffix(img, "@"+digest) || tag == img || env["SB_KUBEPOD_TOOLBOX_FOLLOW_VERSION"] != "true" {
			t.Fatalf("toolbox image %q, follow %q: want the stamped image, following", img, env["SB_KUBEPOD_TOOLBOX_FOLLOW_VERSION"])
		}
		old := version.Version
		t.Cleanup(func() { version.Version = old })
		for _, tc := range []struct{ worker, want string }{
			{tag, img},
			{"v99.0.0", "ghcr.io/aerol-ai/aerolvm:v99.0.0"},
		} {
			version.Version = tc.worker
			cfg, err := podEnvLoad(t, out, nil)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Kubepod.ToolboxImage != tc.want {
				t.Fatalf("worker %s: toolbox image %q, want %q", tc.worker, cfg.Kubepod.ToolboxImage, tc.want)
			}
		}
	})
	t.Run("an image of your own is used as it is", func(t *testing.T) {
		out, err := renderChart(helm, append(slices.Clone(podFlags), "--set", "podMode.toolbox.image=registry.bank.example/toolbox:v0.7.6")...)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := workerEnv(t, out, "agent")["SB_KUBEPOD_TOOLBOX_FOLLOW_VERSION"]; ok {
			t.Fatal("an image set in podMode.toolbox.image follows the worker's version")
		}
	})
	for _, r := range []struct {
		name  string
		flags []string
		want  string
	}{
		{"selector not a map", []string{"--set", "podMode.sandboxPods.nodeSelector=pool"}, "podMode.sandboxPods.nodeSelector is a map"},
		{"tolerations not a list", []string{"--set", "podMode.sandboxPods.tolerations=spot"}, "podMode.sandboxPods.tolerations is a list"},
	} {
		t.Run("refused: "+r.name, func(t *testing.T) {
			if _, err := renderChart(helm, append(slices.Clone(podFlags), r.flags...)...); err == nil || !strings.Contains(err.Error(), r.want) {
				t.Fatalf("err = %v, want %q", err, r.want)
			}
		})
	}
}
