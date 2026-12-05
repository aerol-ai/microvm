package models

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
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
