package envbox_test

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/envbox"
	"github.com/aerol-ai/microvm/pkg/models"
)

// sdkNames are the five SDKs whose boxes testdata/sdk/ holds. Each SDK's tests
// write its file (ENVBOX_WRITE_SDK_BOXES=1) from its real create path: a
// fake server answers GET /v1/confidential with vectors.json's env key,
// and the file keeps the create body the SDK sent. A box's one-time key
// and nonce are random, so these are not byte-for-byte vectors; they show
// that what each SDK sends opens here and in the guest
// (cmd/aerolvm-guest-init TestEnvBoxSDKBoxes).
var sdkNames = []string{"go", "typescript", "python", "rust", "java"}

// sdkScenarios are the creates every SDK's file holds, in order.
var sdkScenarios = []string{
	"the image's own command, a team's sandbox, the env key as base64 DER",
	"a container_command, an operator's sandbox, the env key as PEM",
}

// sdkBoxes is one SDK's testdata/sdk/<sdk>.json.
type sdkBoxes struct {
	Comment string `json:"comment"`
	SDK     string `json:"sdk"`
	Creates []struct {
		Name    string            `json:"name"`
		Owner   string            `json:"owner"`
		KeyARN  string            `json:"key_arn"`
		Env     map[string]string `json:"env"`
		Request json.RawMessage   `json:"request"`
	} `json:"creates"`
}

func readSDKBoxes(t *testing.T, sdk string) sdkBoxes {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "sdk", sdk+".json"))
	if err != nil {
		t.Fatalf("%v: each SDK's tests write it with ENVBOX_WRITE_SDK_BOXES=1", err)
	}
	var b sdkBoxes
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	return b
}

func vectorsEnvKey(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Private string `json:"env_key_private_key"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	d, err := hex.DecodeString(v.Private)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ecdh.P256().NewPrivateKey(d)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestSDKBoxes: each SDK's create body passes the server's checks
// (NormalizeConfidentialCreate, CheckSealedEnvOwner), carries no plain env,
// and its box names this create (key, image, profile, owner, command) and
// opens with the env key to the env the SDK sealed.
func TestSDKBoxes(t *testing.T) {
	envKey := vectorsEnvKey(t)
	seen := map[string]string{}
	for _, sdk := range sdkNames {
		t.Run(sdk, func(t *testing.T) {
			b := readSDKBoxes(t, sdk)
			if b.SDK != sdk {
				t.Fatalf("the file says sdk %q", b.SDK)
			}
			var names []string
			for _, c := range b.Creates {
				names = append(names, c.Name)
			}
			if !slices.Equal(names, sdkScenarios) {
				t.Fatalf("creates %q, want %q", names, sdkScenarios)
			}
			for _, c := range b.Creates {
				t.Run(c.Name, func(t *testing.T) {
					for _, v := range c.Env {
						if len(v) >= 6 && bytes.Contains(c.Request, []byte(v)) {
							t.Fatal("the create body holds an env value in the clear")
						}
					}
					var req models.CreateSandboxRequest
					if err := json.Unmarshal(c.Request, &req); err != nil {
						t.Fatal(err)
					}
					if len(req.Env) != 0 || req.Confidential == nil || len(req.Confidential.SealedEnv) == 0 {
						t.Fatalf("env %v, confidential %+v: want a sealed env and no plain env", req.Env, req.Confidential)
					}
					if req.Confidential.Profile != confidential.ProfileSealed {
						t.Fatalf("profile %q: the SDK names the sealed profile", req.Confidential.Profile)
					}
					if err := models.NormalizeConfidentialCreate(&req); err != nil {
						t.Fatalf("the server refuses the create: %v", err)
					}
					if err := models.CheckSealedEnvOwner(&req, c.Owner); err != nil {
						t.Fatalf("the server refuses the owner: %v", err)
					}
					box := req.Confidential.SealedEnv
					h, err := envbox.ParseHeader(box)
					if err != nil {
						t.Fatal(err)
					}
					if h.KeyARN != c.KeyARN || h.Owner != c.Owner || h.Profile != confidential.ProfileSealed ||
						h.Image != confidential.PulledDigest(req.Image) || h.Command != confidential.CommandText(req.ContainerCommand) {
						t.Fatalf("header %+v is not this create's", h)
					}
					epk, err := envbox.ParsePublicKey(h.EphemeralKey)
					if err != nil {
						t.Fatal(err)
					}
					z, err := envKey.ECDH(epk)
					if err != nil {
						t.Fatal(err)
					}
					_, env, err := envbox.Open(box, z)
					if err != nil {
						t.Fatal(err)
					}
					if !maps.Equal(env, c.Env) {
						t.Fatalf("opened %d names, want the %d the SDK sealed", len(env), len(c.Env))
					}
					key := base64.StdEncoding.EncodeToString(h.EphemeralKey)
					if other, dup := seen[key]; dup {
						t.Fatalf("the one-time key repeats %s's", other)
					}
					seen[key] = sdk + "/" + c.Name
				})
			}
		})
	}
}
