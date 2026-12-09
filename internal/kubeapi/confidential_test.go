package kubeapi

import (
	"net/http"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/models"
)

// TestCreateFromNeverSetsConfidential: the agent-sandbox API has no way to
// ask for the create's confidential field (owner decision, 2026-12-03). A
// body that names it, or a sealed env, anywhere is refused for that path,
// and a create on the firecracker-nitro runtime class is an ordinary
// create with plain env. So it runs only on a node in direct mode (a
// confidential node takes only creates with the field: 409
// placement_unsatisfiable where there is none), and a command or args on
// it is refused with 400 container_command_unsupported, as a direct-mode
// guest starts no command.
func TestCreateFromNeverSetsConfidential(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
	}{
		{"on the spec", strings.Replace(goodCreate, `"shutdownTime"`, `"confidential": {"profile": "sealed"}, "shutdownTime"`, 1), "spec.confidential"},
		{"on the pod spec", strings.Replace(goodCreate, `"runtimeClassName"`, `"confidential": {}, "runtimeClassName"`, 1), "spec.podTemplate.spec.confidential"},
		{"on the container", strings.Replace(goodCreate, `"name": "main"`, `"name": "main", "confidential": {}`, 1), "containers[0].confidential"},
		{"sealed env on the spec", strings.Replace(goodCreate, `"shutdownTime"`, `"sealed_env": "YWVyb2x2bS1lbnZib3gvMQ==", "shutdownTime"`, 1), "spec.sealed_env"},
		{"sealed env on the pod spec", strings.Replace(goodCreate, `"runtimeClassName"`, `"sealedEnv": "x", "runtimeClassName"`, 1), "spec.podTemplate.spec.sealedEnv"},
		{"sealed env on the container", strings.Replace(goodCreate, `"name": "main"`, `"name": "main", "sealed_env": "x"`, 1), "containers[0].sealed_env"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := CreateFrom([]byte(tc.body), now, fixed); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want a refusal naming %q", err, tc.want)
			}
		})
	}
	nitro := strings.Replace(goodCreate, `"runtimeClassName": "gvisor"`, `"runtimeClassName": "firecracker-nitro"`, 1)
	req, _, err := CreateFrom([]byte(nitro), now, fixed)
	if err != nil {
		t.Fatal(err)
	}
	if req.Runtime != models.RuntimeFirecrackerNitro || req.Confidential != nil || req.Env["MODE"] != "dev" {
		t.Fatalf("runtime %q confidential %+v env %v, want firecracker-nitro, no field, plain env", req.Runtime, req.Confidential, req.Env)
	}
}

// TestClaimRefusesConfidential: a claim cannot name the field either; its
// own field table refuses it before the warm pool is read.
func TestClaimRefusesConfidential(t *testing.T) {
	r := claimRig(t, "Allowed")
	body := `{"metadata":{"name":"c"},"spec":{"warmPoolRef":{"name":"pool"},"confidential":{"profile":"sealed"}}}`
	rr, out := r.call(t, http.MethodPost, ext+"/namespaces/a/sandboxclaims", body)
	if msg, _ := out["message"].(string); rr.Code != http.StatusUnprocessableEntity || !strings.Contains(msg, "spec.confidential") {
		t.Fatalf("a claim with the field = %d %v, want 422 naming spec.confidential", rr.Code, out)
	}
}
