package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/aerol-ai/microvm/internal/version"
)

// KubepodToleration is one toleration every sandbox pod gets
// (SB_KUBEPOD_SANDBOX_TOLERATIONS), as core/v1 Toleration writes it.
type KubepodToleration struct {
	Key               string `json:"key,omitempty"`
	Operator          string `json:"operator,omitempty"`
	Value             string `json:"value,omitempty"`
	Effect            string `json:"effect,omitempty"`
	TolerationSeconds *int64 `json:"tolerationSeconds,omitempty"`
}

// releaseVersionRE is a release's version, which is also its image tag
// (release.yml builds both from the release tag; scripts/k8s-dev.sh too).
// A local build's `git describe` (v0.7.7-12-gabc123) does not match: its
// image tag says nothing about it.
var releaseVersionRE = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$`)

// toolboxImageFor is the toolbox image a worker of version ver uses when
// it follows its own version (SB_KUBEPOD_TOOLBOX_FOLLOW_VERSION): image's
// tag becomes ver. An upgrade changes the worker's image in place, never
// its env, so the configured image keeps the version the worker pod was
// made with, and every new sandbox pod would get that release's toolboxd.
// Only a tag that is itself a release version is replaced, and only by a
// release version: a bare digest, another tag (latest, a mirror's own) or
// a local build keeps the image as configured. A chart from a release
// names the image by tag and digest (image.digests): while the worker runs
// that release the image is kept, digest and all; once it runs another,
// the digest names the old release's image, so it is dropped with the
// old tag.
func toolboxImageFor(image, ver string) string {
	if !releaseVersionRE.MatchString(ver) {
		return image
	}
	ref, _, _ := strings.Cut(image, "@")
	i := strings.LastIndexByte(ref, ':')
	if i < 0 || strings.Contains(ref[i:], "/") || !releaseVersionRE.MatchString(ref[i+1:]) {
		return image
	}
	if ref[i+1:] == ver {
		return image
	}
	return ref[:i+1] + ver
}

// loadKubepodSandboxPods reads what every sandbox pod gets from the
// worker's settings: the toolbox image this worker's version calls for,
// and where the pods may run.
func loadKubepodSandboxPods(k *KubepodConfig) error {
	k.ToolboxImageConfigured = k.ToolboxImage
	if v := strings.TrimSpace(os.Getenv("SB_KUBEPOD_TOOLBOX_FOLLOW_VERSION")); v != "" {
		on, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("SB_KUBEPOD_TOOLBOX_FOLLOW_VERSION must be true or false, got %q", v)
		}
		if on {
			k.ToolboxImage = toolboxImageFor(k.ToolboxImage, version.Version)
		}
	}
	if v := strings.TrimSpace(os.Getenv("SB_KUBEPOD_SANDBOX_NODE_SELECTOR")); v != "" {
		if err := strictJSON(v, &k.SandboxNodeSelector); err != nil {
			return fmt.Errorf("SB_KUBEPOD_SANDBOX_NODE_SELECTOR must be a JSON object of node labels: %w", err)
		}
		for key, val := range k.SandboxNodeSelector {
			if !validLabelKey(key) || !labelValueRE.MatchString(val) {
				return fmt.Errorf("SB_KUBEPOD_SANDBOX_NODE_SELECTOR: %q: %q is not a node label", key, val)
			}
		}
	}
	if v := strings.TrimSpace(os.Getenv("SB_KUBEPOD_SANDBOX_TOLERATIONS")); v != "" {
		if err := strictJSON(v, &k.SandboxTolerations); err != nil {
			return fmt.Errorf("SB_KUBEPOD_SANDBOX_TOLERATIONS must be a JSON list of tolerations: %w", err)
		}
		for i, t := range k.SandboxTolerations {
			if err := t.validate(); err != nil {
				return fmt.Errorf("SB_KUBEPOD_SANDBOX_TOLERATIONS[%d]: %w", i, err)
			}
		}
	}
	return nil
}

func strictJSON(s string, out any) error {
	dec := json.NewDecoder(bytes.NewReader([]byte(s)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if dec.More() {
		return fmt.Errorf("more than one JSON value")
	}
	return nil
}

var (
	labelNameRE  = regexp.MustCompile(`^[A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?$`)
	labelValueRE = regexp.MustCompile(`^([A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?)?$`)
	dnsNameRE    = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
)

// validLabelKey is a Kubernetes label key: a name, with an optional DNS
// prefix and a slash.
func validLabelKey(k string) bool {
	prefix, name, found := strings.Cut(k, "/")
	if !found {
		return labelNameRE.MatchString(k)
	}
	return len(prefix) <= 253 && dnsNameRE.MatchString(prefix) && labelNameRE.MatchString(name)
}

// validate checks what the API server would, so a bad value fails the
// worker at boot rather than every create.
func (t KubepodToleration) validate() error {
	switch t.Operator {
	case "", "Equal":
		if t.Key == "" {
			return fmt.Errorf("a toleration with no key must use operator Exists")
		}
	case "Exists":
		if t.Value != "" {
			return fmt.Errorf("operator Exists takes no value")
		}
	default:
		return fmt.Errorf("operator %q is not Equal or Exists", t.Operator)
	}
	if t.Key != "" && !validLabelKey(t.Key) {
		return fmt.Errorf("key %q is not a taint key", t.Key)
	}
	if !labelValueRE.MatchString(t.Value) {
		return fmt.Errorf("value %q is not a taint value", t.Value)
	}
	switch t.Effect {
	case "", "NoSchedule", "PreferNoSchedule", "NoExecute":
	default:
		return fmt.Errorf("effect %q is not NoSchedule, PreferNoSchedule or NoExecute", t.Effect)
	}
	if t.TolerationSeconds != nil && t.Effect != "NoExecute" {
		return fmt.Errorf("tolerationSeconds needs effect NoExecute")
	}
	return nil
}
