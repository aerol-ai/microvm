package config

import (
	"reflect"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/version"
)

// An in-place upgrade changes the worker's image, never its env: the
// toolbox image follows the worker's own release version, and only a
// release-shaped tag of a release build does.
func TestToolboxImageFor(t *testing.T) {
	for _, tc := range []struct {
		image, ver, want string
	}{
		{"ghcr.io/aerol-ai/aerolvm:v0.7.6", "v0.7.7", "ghcr.io/aerol-ai/aerolvm:v0.7.7"},
		{"registry.example:5000/mirror/aerolvm:v0.7.6", "v0.7.7", "registry.example:5000/mirror/aerolvm:v0.7.7"},
		{"aerolvm.local/aerolvm:v0.0.0-dev.1", "v0.0.0-dev.2", "aerolvm.local/aerolvm:v0.0.0-dev.2"},
		// The same version: unchanged.
		{"ghcr.io/aerol-ai/aerolvm:v0.7.7", "v0.7.7", "ghcr.io/aerol-ai/aerolvm:v0.7.7"},
		// A local build's version names no image.
		{"ghcr.io/aerol-ai/aerolvm:v0.7.6", "dev", "ghcr.io/aerol-ai/aerolvm:v0.7.6"},
		{"ghcr.io/aerol-ai/aerolvm:v0.7.6", "v0.7.7-12-gabc123", "ghcr.io/aerol-ai/aerolvm:v0.7.6"},
		// A chart from a release names the image by tag and digest
		// (image.digests): kept while the worker runs that release, and
		// after an in-place upgrade the old digest goes with the old tag
		// (review P2-R3).
		{"ghcr.io/aerol-ai/aerolvm:v0.7.7@sha256:abc", "v0.7.7", "ghcr.io/aerol-ai/aerolvm:v0.7.7@sha256:abc"},
		{"ghcr.io/aerol-ai/aerolvm:v0.7.6@sha256:abc", "v0.7.7", "ghcr.io/aerol-ai/aerolvm:v0.7.7"},
		{"registry.example:5000/aerolvm:v0.7.6@sha256:abc", "v0.7.7", "registry.example:5000/aerolvm:v0.7.7"},
		// A bare digest, another tag, or no tag: as configured.
		{"ghcr.io/aerol-ai/aerolvm@sha256:abc", "v0.7.7", "ghcr.io/aerol-ai/aerolvm@sha256:abc"},
		{"registry.example:5000/aerolvm@sha256:abc", "v0.7.7", "registry.example:5000/aerolvm@sha256:abc"},
		{"mirror.example/aerolvm:stable@sha256:abc", "v0.7.7", "mirror.example/aerolvm:stable@sha256:abc"},
		{"mirror.example/aerolvm:stable", "v0.7.7", "mirror.example/aerolvm:stable"},
		{"registry.example:5000/aerolvm", "v0.7.7", "registry.example:5000/aerolvm"},
	} {
		if got := toolboxImageFor(tc.image, tc.ver); got != tc.want {
			t.Errorf("toolboxImageFor(%q, %q) = %q, want %q", tc.image, tc.ver, got, tc.want)
		}
	}
}

// Review P2-R3: a pod-mode worker's SB_KUBEPOD_TOOLBOX_IMAGE comes from the
// chart's image helper, which names a release chart's image by tag and
// digest. An in-place upgrade never changes the worker's env, so unless the
// follow drops the old digest, new sandbox pods keep the old toolboxd.
func TestToolboxFollowsAnInPlaceUpgradeWithAStampedChart(t *testing.T) {
	stamped := "ghcr.io/aerol-ai/aerolvm:v0.7.14@sha256:" + strings.Repeat("a", 64)
	got := toolboxImageFor(stamped, "v0.7.15")
	if !strings.Contains(got, ":v0.7.15") {
		t.Fatalf("worker v0.7.15 uses toolbox image %s: its new sandbox pods get v0.7.14's toolboxd", got)
	}
}

// Review round 3: a stamped chart image through an in-place upgrade and a
// rollback (the env never changes, the worker's version does), a mirror
// with a port, and a bare digest.
func TestToolboxImageThroughUpgradeAndRollback(t *testing.T) {
	d := "@sha256:" + strings.Repeat("a", 64)
	stamped := "ghcr.io/aerol-ai/aerolvm:v0.7.14" + d
	for _, s := range []struct{ ver, want string }{
		{"v0.7.14", stamped},                            // the chart's own release: digest kept
		{"v0.7.15", "ghcr.io/aerol-ai/aerolvm:v0.7.15"}, // upgraded in place: new tag, old digest dropped
		{"v0.7.14", stamped},                            // rolled back: the stamped digest again
		{"v0.7.14-12-gabc123", stamped},                 // a local build: as configured
	} {
		if got := toolboxImageFor(stamped, s.ver); got != s.want {
			t.Fatalf("worker %s: toolbox %s, want %s", s.ver, got, s.want)
		}
	}
	mirror := "localhost:5000/aerol/aerolvm:v0.7.14" + d
	if got := toolboxImageFor(mirror, "v0.7.15"); got != "localhost:5000/aerol/aerolvm:v0.7.15" {
		t.Fatalf("mirror with a port: %s", got)
	}
	bare := "localhost:5000/aerol/aerolvm" + d
	if got := toolboxImageFor(bare, "v0.7.15"); got != bare {
		t.Fatalf("bare digest: %s", got)
	}
}

func TestLoadKubepodSandboxPods(t *testing.T) {
	old := version.Version
	t.Cleanup(func() { version.Version = old })
	version.Version = "v1.2.3"

	t.Run("follow: the worker's own version", func(t *testing.T) {
		podModeEnv(t)
		t.Setenv("SB_KUBEPOD_TOOLBOX_IMAGE", "ghcr.io/aerol-ai/aerolvm:v1.2.2")
		t.Setenv("SB_KUBEPOD_TOOLBOX_FOLLOW_VERSION", "true")
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Kubepod.ToolboxImage != "ghcr.io/aerol-ai/aerolvm:v1.2.3" || cfg.Kubepod.ToolboxImageConfigured != "ghcr.io/aerol-ai/aerolvm:v1.2.2" {
			t.Fatalf("toolbox image %q (configured %q)", cfg.Kubepod.ToolboxImage, cfg.Kubepod.ToolboxImageConfigured)
		}
	})

	t.Run("not asked: as configured", func(t *testing.T) {
		for _, v := range []string{"", "false"} {
			podModeEnv(t)
			t.Setenv("SB_KUBEPOD_TOOLBOX_IMAGE", "ghcr.io/aerol-ai/aerolvm:v1.2.2")
			t.Setenv("SB_KUBEPOD_TOOLBOX_FOLLOW_VERSION", v)
			cfg, err := Load()
			if err != nil || cfg.Kubepod.ToolboxImage != "ghcr.io/aerol-ai/aerolvm:v1.2.2" {
				t.Fatalf("follow %q: %q, %v", v, cfg.Kubepod.ToolboxImage, err)
			}
		}
	})

	t.Run("where sandbox pods run", func(t *testing.T) {
		podModeEnv(t)
		t.Setenv("SB_KUBEPOD_SANDBOX_NODE_SELECTOR", `{"aerolvm.io/pool":"sandboxes","kubernetes.io/arch":"amd64"}`)
		t.Setenv("SB_KUBEPOD_SANDBOX_TOLERATIONS", `[{"key":"aerolvm.io/sandboxes","operator":"Exists","effect":"NoSchedule"},{"key":"spot","operator":"Equal","value":"true","effect":"NoExecute","tolerationSeconds":60}]`)
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		secs := int64(60)
		want := []KubepodToleration{
			{Key: "aerolvm.io/sandboxes", Operator: "Exists", Effect: "NoSchedule"},
			{Key: "spot", Operator: "Equal", Value: "true", Effect: "NoExecute", TolerationSeconds: &secs},
		}
		if !reflect.DeepEqual(cfg.Kubepod.SandboxNodeSelector, map[string]string{"aerolvm.io/pool": "sandboxes", "kubernetes.io/arch": "amd64"}) ||
			!reflect.DeepEqual(cfg.Kubepod.SandboxTolerations, want) {
			t.Fatalf("placement = %+v %+v", cfg.Kubepod.SandboxNodeSelector, cfg.Kubepod.SandboxTolerations)
		}
	})

	for _, tc := range []struct {
		name, env, value, want string
	}{
		{"follow not a bool", "SB_KUBEPOD_TOOLBOX_FOLLOW_VERSION", "yes", "true or false"},
		{"selector not JSON", "SB_KUBEPOD_SANDBOX_NODE_SELECTOR", "pool=sandboxes", "JSON object"},
		{"selector of numbers", "SB_KUBEPOD_SANDBOX_NODE_SELECTOR", `{"pool":1}`, "JSON object"},
		{"selector, two values", "SB_KUBEPOD_SANDBOX_NODE_SELECTOR", `{"a":"b"} {"c":"d"}`, "more than one"},
		{"selector key", "SB_KUBEPOD_SANDBOX_NODE_SELECTOR", `{"bad key":"x"}`, "not a node label"},
		{"selector prefix", "SB_KUBEPOD_SANDBOX_NODE_SELECTOR", `{"Bad_Prefix/pool":"x"}`, "not a node label"},
		{"selector value", "SB_KUBEPOD_SANDBOX_NODE_SELECTOR", `{"pool":"not valid!"}`, "not a node label"},
		{"tolerations not a list", "SB_KUBEPOD_SANDBOX_TOLERATIONS", `{"key":"a"}`, "JSON list"},
		{"toleration field", "SB_KUBEPOD_SANDBOX_TOLERATIONS", `[{"key":"a","operater":"Exists"}]`, "JSON list"},
		{"no key, Equal", "SB_KUBEPOD_SANDBOX_TOLERATIONS", `[{"value":"x"}]`, "must use operator Exists"},
		{"Exists with a value", "SB_KUBEPOD_SANDBOX_TOLERATIONS", `[{"key":"a","operator":"Exists","value":"x"}]`, "takes no value"},
		{"operator", "SB_KUBEPOD_SANDBOX_TOLERATIONS", `[{"key":"a","operator":"In"}]`, "is not Equal or Exists"},
		{"key", "SB_KUBEPOD_SANDBOX_TOLERATIONS", `[{"key":"a b"}]`, "not a taint key"},
		{"value", "SB_KUBEPOD_SANDBOX_TOLERATIONS", `[{"key":"a","value":"x y"}]`, "not a taint value"},
		{"effect", "SB_KUBEPOD_SANDBOX_TOLERATIONS", `[{"key":"a","effect":"Never"}]`, "is not NoSchedule"},
		{"seconds without NoExecute", "SB_KUBEPOD_SANDBOX_TOLERATIONS", `[{"key":"a","effect":"NoSchedule","tolerationSeconds":5}]`, "needs effect NoExecute"},
	} {
		t.Run("refused: "+tc.name, func(t *testing.T) {
			podModeEnv(t)
			t.Setenv(tc.env, tc.value)
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load = %v, want %q", err, tc.want)
			}
		})
	}
}
