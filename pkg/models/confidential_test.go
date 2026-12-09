package models

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const testDigestImage = "python@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// TestNormalizeConfidentialCreate: a create with the field gets
// firecracker-nitro when it names no runtime, and is refused before any
// work when it cannot be confidential on any node (400) or would hand the
// guest env in the clear (409). A create without the field is untouched.
func TestNormalizeConfidentialCreate(t *testing.T) {
	sealed := func() *ConfidentialRequest { return &ConfidentialRequest{Profile: "sealed"} }
	for _, tc := range []struct {
		name        string
		req         CreateSandboxRequest
		wantErr     error
		wantText    string
		wantRuntime string
		wantProfile string
	}{
		{name: "no field: untouched", req: CreateSandboxRequest{Image: "python:3.12", Env: map[string]string{"A": "b"}}, wantRuntime: ""},
		{name: "no runtime becomes nitro", req: CreateSandboxRequest{Image: testDigestImage, Confidential: sealed()},
			wantRuntime: RuntimeFirecrackerNitro, wantProfile: "sealed"},
		{name: "nitro kept, profile settled", req: CreateSandboxRequest{Image: testDigestImage, Runtime: " firecracker-nitro ", Confidential: &ConfidentialRequest{Profile: " Open "}},
			wantRuntime: RuntimeFirecrackerNitro, wantProfile: "open"},
		{name: "any profile", req: CreateSandboxRequest{Image: testDigestImage, Confidential: &ConfidentialRequest{}},
			wantRuntime: RuntimeFirecrackerNitro, wantProfile: ""},
		{name: "unknown profile", req: CreateSandboxRequest{Image: testDigestImage, Confidential: &ConfidentialRequest{Profile: "locked"}},
			wantErr: ErrInvalidConfidential, wantText: `"locked"`},
		{name: "another runtime", req: CreateSandboxRequest{Image: testDigestImage, Runtime: RuntimeDocker, Confidential: sealed()},
			wantErr: ErrInvalidConfidential, wantText: `not "docker"`},
		{name: "KVM firecracker", req: CreateSandboxRequest{Image: testDigestImage, Runtime: RuntimeFirecracker, Confidential: sealed()},
			wantErr: ErrInvalidConfidential, wantText: `not "firecracker"`},
		{name: "a template", req: CreateSandboxRequest{Image: testDigestImage, TemplateID: "tpl-1", Confidential: sealed()},
			wantErr: ErrInvalidConfidential, wantText: "template_id"},
		{name: "a tagged image", req: CreateSandboxRequest{Image: "python:3.12", Confidential: sealed()},
			wantErr: ErrInvalidConfidential, wantText: "named by its digest"},
		{name: "a short digest", req: CreateSandboxRequest{Image: "python@sha256:0123", Confidential: sealed()},
			wantErr: ErrInvalidConfidential, wantText: "named by its digest"},
		{name: "plain env", req: CreateSandboxRequest{Image: testDigestImage, Env: map[string]string{"TOKEN": "x"}, Confidential: sealed()},
			wantErr: ErrConfidentialRefused, wantText: "the SDK seals"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := tc.req
			var before *ConfidentialRequest
			if req.Confidential != nil {
				copied := *req.Confidential
				before = &copied
			}
			orig := req.Confidential
			err := NormalizeConfidentialCreate(&req)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) || !strings.Contains(err.Error(), tc.wantText) {
					t.Fatalf("err = %v, want %v containing %q", err, tc.wantErr, tc.wantText)
				}
				return
			}
			if err != nil {
				t.Fatalf("err = %v", err)
			}
			if req.Runtime != tc.wantRuntime {
				t.Fatalf("runtime = %q, want %q", req.Runtime, tc.wantRuntime)
			}
			if req.Confidential != nil && req.Confidential.Profile != tc.wantProfile {
				t.Fatalf("profile = %q, want %q", req.Confidential.Profile, tc.wantProfile)
			}
			// The caller's own field is never written through the pointer.
			if orig != nil && !reflect.DeepEqual(*orig, *before) {
				t.Fatalf("the caller's field changed: %+v, was %+v", *orig, *before)
			}
			// A second run changes nothing.
			again := req
			if err := NormalizeConfidentialCreate(&again); err != nil || again.Runtime != req.Runtime {
				t.Fatalf("second run: %v, runtime %q", err, again.Runtime)
			}
		})
	}
	if err := NormalizeConfidentialCreate(nil); err != nil {
		t.Fatalf("nil request: %v", err)
	}
}

// TestNormalizeConfidentialCreateChecksTheCommand: a confidential guest
// takes the KVM backend's command rules, because its command rides the
// guest init's BOOT line. The router runs this check before placement, so
// a command the guest cannot take is a 400 before any Raft write, not a
// refusal from the worker's driver after the reservation. The refusal
// names the size, never the command.
func TestNormalizeConfidentialCreateChecksTheCommand(t *testing.T) {
	atLimit := []string{strings.Repeat("x", MaxFirecrackerCommandJSONBytes-4)} // ["…"] adds 4 bytes
	overLimit := []string{strings.Repeat("x", MaxFirecrackerCommandJSONBytes-3)}
	for _, tc := range []struct {
		name     string
		argv     []string
		wantErr  error
		wantText string
	}{
		{name: "no command: the image's own"},
		{name: "under the limit", argv: []string{"python3", "-m", "http.server", "8080"}},
		{name: "at the limit", argv: atLimit},
		{name: "over the limit", argv: overLimit, wantText: "769 bytes as JSON; a Firecracker VM takes at most 768"},
		{name: "a NUL byte", argv: []string{"sh", "-c", "a\x00b"}, wantErr: ErrContainerCommandNUL},
		{name: "no program", argv: []string{"", "x"}, wantErr: ErrContainerCommandNoProgram},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := CreateSandboxRequest{Image: testDigestImage, ContainerCommand: tc.argv, Confidential: &ConfidentialRequest{Profile: "sealed"}}
			err := NormalizeConfidentialCreate(&req)
			if tc.wantErr == nil && tc.wantText == "" {
				if err != nil {
					t.Fatalf("err = %v, want none", err)
				}
				if req.Runtime != RuntimeFirecrackerNitro {
					t.Fatalf("runtime = %q, want %q", req.Runtime, RuntimeFirecrackerNitro)
				}
				return
			}
			if !errors.Is(err, ErrInvalidConfidential) {
				t.Fatalf("err = %v, want %v (a 400)", err, ErrInvalidConfidential)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want it to wrap %v", err, tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantText)
			}
			if strings.Contains(err.Error(), "xxxx") {
				t.Fatalf("the refusal names the command: %v", err)
			}
		})
	}

	// The command is checked before env: a create with both gets the 400
	// for the command, not the 409 for env, so the caller fixes the one
	// thing no node could ever take.
	t.Run("plain env too: the command first", func(t *testing.T) {
		req := CreateSandboxRequest{Image: testDigestImage, ContainerCommand: overLimit, Env: map[string]string{"TOKEN": "x"},
			Confidential: &ConfidentialRequest{Profile: "sealed"}}
		err := NormalizeConfidentialCreate(&req)
		if !errors.Is(err, ErrInvalidConfidential) || errors.Is(err, ErrConfidentialRefused) || !strings.Contains(err.Error(), "at most 768") {
			t.Fatalf("err = %v, want %v for the command, not %v", err, ErrInvalidConfidential, ErrConfidentialRefused)
		}
	})

	// A firecracker-nitro create without the field is left alone: it may
	// land on a direct-mode node, whose guest runs no command, so only a
	// confidential node's driver refuses it.
	t.Run("firecracker-nitro without the field", func(t *testing.T) {
		req := CreateSandboxRequest{Image: testDigestImage, Runtime: RuntimeFirecrackerNitro, ContainerCommand: overLimit}
		if err := NormalizeConfidentialCreate(&req); err != nil {
			t.Fatalf("err = %v, want none", err)
		}
		if req.Runtime != RuntimeFirecrackerNitro || req.Confidential != nil {
			t.Fatalf("request changed: runtime %q, confidential %+v", req.Runtime, req.Confidential)
		}
	})
}

func TestImageNamedByDigest(t *testing.T) {
	for image, want := range map[string]bool{
		testDigestImage: true,
		"registry.example.com:5000/team/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef": true,
		"  " + testDigestImage + " ": true,
		"python:3.12":                false,
		"python@sha256:0123":         false,
		"python@sha512:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef": false,
		"python@sha256:0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef": false,
		"@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef":       false,
		"": false,
	} {
		if got := ImageNamedByDigest(image); got != want {
			t.Errorf("ImageNamedByDigest(%q) = %v, want %v", image, got, want)
		}
	}
}

// TestConfidentialFits: a node takes a confidential create only when it
// reports a profile (no unknown-allow), and the profile asked for, if any.
func TestConfidentialFits(t *testing.T) {
	for _, tc := range []struct {
		want, node string
		fits       bool
	}{
		{"", "sealed", true},
		{"sealed", "sealed", true},
		{"open", "sealed", false},
		{"", "", false},
		{"sealed", "", false},
	} {
		if got := ConfidentialFits(tc.want, tc.node); got != tc.fits {
			t.Errorf("ConfidentialFits(%q, %q) = %v, want %v", tc.want, tc.node, got, tc.fits)
		}
	}
}

// TestConfidentialUnavailableError names what is missing, and is the 409
// sentinel.
func TestConfidentialUnavailableError(t *testing.T) {
	for _, tc := range []struct {
		profile string
		anyNode bool
		want    string
	}{
		{"", false, "confidential_unavailable: no node runs confidential sandboxes"},
		{"", true, "confidential_unavailable: no node runs confidential sandboxes"},
		{"sealed", false, "confidential_unavailable: no node runs confidential sandboxes"},
		{"open", true, `confidential_unavailable: no node runs confidential sandboxes with the "open" profile`},
	} {
		err := ConfidentialUnavailableError(tc.profile, tc.anyNode)
		if !errors.Is(err, ErrConfidentialUnavailable) || err.Error() != tc.want {
			t.Errorf("(%q, %v) = %v, want %q", tc.profile, tc.anyNode, err, tc.want)
		}
	}
}

// TestNewConfidentialInfo: profiles are sorted and unique, never null on
// the wire, and available means at least one.
func TestNewConfidentialInfo(t *testing.T) {
	got := NewConfidentialInfo([]string{"sealed", "", "open", "sealed", " open "})
	if !got.Available || !slices.Equal(got.Profiles, []string{"open", "sealed"}) {
		t.Fatalf("info = %+v", got)
	}
	none := NewConfidentialInfo(nil)
	raw, err := json.Marshal(none)
	if err != nil || string(raw) != `{"available":false,"profiles":[],"owner":""}` {
		t.Fatalf("empty info JSON = %s, %v", raw, err)
	}
}

// TestConfidentialPlacement reads what placement filters on.
func TestConfidentialPlacement(t *testing.T) {
	var nilReq *CreateSandboxRequest
	if needs, _ := nilReq.ConfidentialPlacement(); needs {
		t.Fatal("a nil request needs a confidential node")
	}
	if needs, _ := (&CreateSandboxRequest{}).ConfidentialPlacement(); needs {
		t.Fatal("a plain request needs a confidential node")
	}
	needs, profile := (&CreateSandboxRequest{Confidential: &ConfidentialRequest{Profile: " Sealed "}}).ConfidentialPlacement()
	if !needs || profile != "sealed" {
		t.Fatalf("(%v, %q), want (true, sealed)", needs, profile)
	}
}

// TestCreateConfidentialJSON: the field is optional on the wire, and the
// response field is left out for a sandbox that is not confidential.
func TestCreateConfidentialJSON(t *testing.T) {
	var req CreateSandboxRequest
	if err := json.Unmarshal([]byte(`{"image":"x","confidential":{"profile":"sealed"}}`), &req); err != nil ||
		req.Confidential == nil || req.Confidential.Profile != "sealed" {
		t.Fatalf("decode = %+v, %v", req.Confidential, err)
	}
	if err := json.Unmarshal([]byte(`{"image":"x","confidential":{}}`), &req); err != nil || req.Confidential == nil {
		t.Fatalf("an empty object asks for any profile: %+v, %v", req.Confidential, err)
	}
	raw, _ := json.Marshal(CreateSandboxRequest{Image: "x"})
	if strings.Contains(string(raw), "confidential") {
		t.Fatalf("a plain create carries the field: %s", raw)
	}
	raw, _ = json.Marshal(Sandbox{ID: "sb-1"})
	if strings.Contains(string(raw), "confidential") {
		t.Fatalf("a plain sandbox carries the field: %s", raw)
	}
	raw, _ = json.Marshal(Sandbox{ID: "sb-1", Confidential: &SandboxConfidential{Profile: "sealed"}})
	if !strings.Contains(string(raw), `"confidential":{"profile":"sealed"}`) {
		t.Fatalf("a confidential sandbox: %s", raw)
	}
}

// TestMarkConfidential: only the firecracker-nitro row, and only while some
// node runs confidential guests.
func TestMarkConfidential(t *testing.T) {
	offers := map[string]int{RuntimeFirecrackerNitro: 1, RuntimeDocker: 1}
	check := func(resp ListRuntimesResponse, want bool) {
		t.Helper()
		for _, e := range resp.Runtimes {
			if e.Features.Confidential != (want && e.Name == RuntimeFirecrackerNitro) {
				t.Fatalf("%s confidential = %v", e.Name, e.Features.Confidential)
			}
		}
	}
	resp := ListRuntimes(offers, false)
	resp.MarkConfidential(false)
	check(resp, false)
	resp.MarkConfidential(true)
	check(resp, true)
	// The table itself stays unmarked.
	check(ListRuntimes(offers, false), false)
	var nilResp *ListRuntimesResponse
	nilResp.MarkConfidential(true)
}

// confidentialCanary stands in for a secret: no refusal may name it.
const confidentialCanary = "bank-canary-c0nf1d"

// testRoleARN is a placeholder role, in no real account.
const testRoleARN = "arn:aws:iam::000000000000:role/test-role"

// RefuseConfidentialCreate names the first path that would carry a secret,
// in a fixed order: identity, inject, inspect, env. Identity and inject come
// first because each brings env keys of its own.
func TestRefuseConfidentialCreateOrder(t *testing.T) {
	identity := &IdentityRequest{RoleTag: "reader"}
	inject := []EgressRule{{Host: "a.example", Inject: &EgressInject{Header: "X-Key", SecretRef: "env:K"}}}
	inspect := []EgressRule{{Host: "a.example", Inspect: true}}
	env := map[string]string{"K": confidentialCanary}
	for _, tc := range []struct {
		name string
		req  CreateSandboxRequest
		want string // "" is no refusal
	}{
		{"nothing secret", CreateSandboxRequest{NetworkEgressRules: []EgressRule{{Host: "a.example"}}}, ""},
		{"identity with its env", CreateSandboxRequest{Identity: identity, Env: env}, "cloud identity"},
		{"inject with its env", CreateSandboxRequest{Env: env, NetworkEgressRules: inject}, "credential injection"},
		{"inspect and env", CreateSandboxRequest{Env: env, NetworkEgressRules: inspect}, "TLS inspection"},
		{"env alone", CreateSandboxRequest{Env: env}, "pass it as a sealed env"},
	} {
		err := RefuseConfidentialCreate(&tc.req, false)
		if tc.want == "" {
			if err != nil {
				t.Errorf("%s: %v, want none", tc.name, err)
			}
			continue
		}
		if !errors.Is(err, ErrConfidentialRefused) || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), confidentialCanary) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
}

// Lifecycle options that stop or start a sandbox are refused for a
// confidential one on a node without KMS; destroy timers are not.
func TestRefuseConfidentialLifecycle(t *testing.T) {
	for _, tc := range []struct {
		l    *Lifecycle
		want string
	}{
		{nil, ""},
		{&Lifecycle{DestroyIfIdleFor: time.Hour, DestroyAtAge: time.Hour}, ""},
		{&Lifecycle{StopIfIdleFor: time.Minute}, "stop timers"},
		{&Lifecycle{StopAtAge: time.Hour}, "stop timers"},
		{&Lifecycle{Serverless: true}, "serverless"},
		{&Lifecycle{RestartOnFailure: true}, "restart_on_failure"},
	} {
		err := RefuseConfidentialCreate(&CreateSandboxRequest{Lifecycle: tc.l}, false)
		if tc.want == "" && err != nil || tc.want != "" && (!errors.Is(err, ErrConfidentialRefused) || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%+v: %v, want %q", tc.l, err, tc.want)
		}
	}
}

// The create-time rules with KMS and without, side by side. A create
// passes on exactly one kind of node: with an AWS role on a KMS node,
// without any identity on a node without KMS.
func TestRefuseConfidentialCreateWithKMS(t *testing.T) {
	aws := &IdentityRequest{RoleTag: "deploy", AWSRoleARN: testRoleARN}
	azure := &IdentityRequest{RoleTag: "deploy", AWSRoleARN: testRoleARN,
		AzureClientID: "11111111-2222-3333-4444-555555555555", AzureTenantID: "11111111-2222-3333-4444-666666666666"}
	stop := &Lifecycle{StopIfIdleFor: time.Minute, Serverless: true, RestartOnFailure: true}
	for _, tc := range []struct {
		name       string
		req        CreateSandboxRequest
		kms, plain string // "" is no refusal
	}{
		{"an AWS identity", CreateSandboxRequest{Identity: aws}, "", "cloud identity needs"},
		{"no identity", CreateSandboxRequest{}, "aws_role_arn", ""},
		{"an identity with no role", CreateSandboxRequest{Identity: &IdentityRequest{RoleTag: "deploy"}}, "aws_role_arn", "cloud identity needs"},
		{"a blank role", CreateSandboxRequest{Identity: &IdentityRequest{RoleTag: "deploy", AWSRoleARN: " "}}, "aws_role_arn", "cloud identity needs"},
		{"Azure too", CreateSandboxRequest{Identity: azure}, "AWS only", "cloud identity needs"},
		{"stop, serverless, restart", CreateSandboxRequest{Identity: aws, Lifecycle: stop}, "", "stop timers"},
		{"env", CreateSandboxRequest{Identity: aws, Env: map[string]string{"K": "v"}}, "pass it as a sealed env", "cloud identity needs"},
	} {
		for kms, want := range map[bool]string{true: tc.kms, false: tc.plain} {
			req := tc.req
			err := RefuseConfidentialCreate(&req, kms)
			if want == "" && err != nil || want != "" && (!errors.Is(err, ErrConfidentialRefused) || !strings.Contains(err.Error(), want)) {
				t.Errorf("%s (kms %v): %v, want %q", tc.name, kms, err, want)
			}
		}
	}
}

// TestNitroDirectUnavailableError: the refusal of a plain firecracker-nitro
// create no node in direct mode can take is a placement_unsatisfiable that
// names the reason and the fix, and carries the phrase clients look for.
// It names no node.
func TestNitroDirectUnavailableError(t *testing.T) {
	for _, tt := range []struct {
		thisNode bool
		where    string
	}{
		{false, "no node in direct mode can take this firecracker-nitro create"},
		{true, "the node it reached runs firecracker-nitro sandboxes only as confidential guests"},
	} {
		err := NitroDirectUnavailableError(tt.thisNode)
		if !errors.Is(err, ErrPlacementUnsatisfiable) || errors.Is(err, ErrConfidentialUnavailable) {
			t.Fatalf("thisNode=%v: %v, want ErrPlacementUnsatisfiable only", tt.thisNode, err)
		}
		msg := err.Error()
		for _, want := range []string{ErrorCodePlacementUnsatisfiable + ": " + tt.where, NitroConfidentialOnly, "Use a confidential create", "SB_FIRECRACKER_NITRO_MODE=direct"} {
			if !strings.Contains(msg, want) {
				t.Fatalf("thisNode=%v: message %q does not name %q", tt.thisNode, msg, want)
			}
		}
	}
}
