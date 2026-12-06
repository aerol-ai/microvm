package models

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/envbox"
)

const sealedImage = "registry.example/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// sealedBox seals {K: canary} as an SDK would, with h's fields over the
// defaults (this image, sealed, owner team:a, the image's own program).
func sealedBox(t *testing.T, edit func(*envbox.Header)) []byte {
	t.Helper()
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	h := envbox.Header{KeyARN: "arn:aws:kms:eu-west-1:111122223333:key/env", Image: confidential.PulledDigest(sealedImage),
		Profile: confidential.ProfileSealed, Owner: "team:a", Command: confidential.CommandImage}
	if edit != nil {
		edit(&h)
	}
	box, err := envbox.Seal(rand.Reader, spki, h, map[string]string{"K": "canary-models-sealed-env"})
	if err != nil {
		t.Fatal(err)
	}
	return box
}

// A create's sealed env is checked against the create itself: the sealed
// profile (none becomes sealed), and a box sealed for this create's image,
// profile and command. Plain env next to it stays refused. No refusal
// names the env.
func TestNormalizeConfidentialCreateSealedEnv(t *testing.T) {
	for _, tc := range []struct {
		name        string
		profile     string
		box         func(t *testing.T) []byte
		command     []string
		env         map[string]string
		wantErr     error
		wantText    string
		wantProfile string
	}{
		{name: "no profile becomes sealed", box: func(t *testing.T) []byte { return sealedBox(t, nil) }, wantProfile: "sealed"},
		{name: "the sealed profile", profile: "Sealed", box: func(t *testing.T) []byte { return sealedBox(t, nil) }, wantProfile: "sealed"},
		{name: "a command the box names", command: []string{"/srv/app"}, wantProfile: "sealed", box: func(t *testing.T) []byte {
			return sealedBox(t, func(h *envbox.Header) { h.Command = confidential.CommandText([]string{"/srv/app"}) })
		}},
		{name: "the open profile", profile: "open", box: func(t *testing.T) []byte { return sealedBox(t, nil) },
			wantErr: ErrConfidentialRefused, wantText: `needs the "sealed" profile`},
		{name: "a box for open guests", box: func(t *testing.T) []byte {
			return sealedBox(t, func(h *envbox.Header) { h.Profile = confidential.ProfileOpen })
		}, wantErr: ErrConfidentialRefused, wantText: `needs the "sealed" profile`},
		{name: "a box for another image", box: func(t *testing.T) []byte {
			return sealedBox(t, func(h *envbox.Header) { h.Image = "sha256:" + strings.Repeat("e", 64) })
		}, wantErr: ErrInvalidConfidential, wantText: "sealed for image"},
		{name: "a box for another command", box: func(t *testing.T) []byte { return sealedBox(t, nil) }, command: []string{"sh"},
			wantErr: ErrInvalidConfidential, wantText: "another container_command"},
		{name: "not a box", box: func(*testing.T) []byte { return []byte("not a box") },
			wantErr: ErrInvalidConfidential, wantText: "confidential.sealed_env"},
		{name: "plain env too", box: func(t *testing.T) []byte { return sealedBox(t, nil) }, env: map[string]string{"K": "canary-models-sealed-env"},
			wantErr: ErrConfidentialRefused, wantText: "pass it as a sealed env"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			box := tc.box(t)
			req := CreateSandboxRequest{Image: sealedImage, ContainerCommand: tc.command, Env: tc.env,
				Confidential: &ConfidentialRequest{Profile: tc.profile, SealedEnv: box}}
			err := NormalizeConfidentialCreate(&req)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) || !strings.Contains(err.Error(), tc.wantText) {
					t.Fatalf("err = %v, want %v containing %q", err, tc.wantErr, tc.wantText)
				}
				if strings.Contains(err.Error(), "canary-models-sealed-env") {
					t.Fatalf("the refusal shows the env: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if req.Confidential.Profile != tc.wantProfile || !bytes.Equal(req.Confidential.SealedEnv, box) || !req.SealedEnvPlacement() {
				t.Fatalf("confidential %+v", req.Confidential)
			}
			if needs, profile := req.ConfidentialPlacement(); !needs || profile != "sealed" {
				t.Fatalf("placement %v %q", needs, profile)
			}
		})
	}
	// An empty box is none: no placement rule, no profile forced.
	req := CreateSandboxRequest{Image: sealedImage, Confidential: &ConfidentialRequest{SealedEnv: []byte{}}}
	if err := NormalizeConfidentialCreate(&req); err != nil || req.Confidential.SealedEnv != nil || req.Confidential.Profile != "" || req.SealedEnvPlacement() {
		t.Fatalf("an empty box: %v, %+v", err, req.Confidential)
	}
	var nilReq *CreateSandboxRequest
	if nilReq.SealedEnvPlacement() {
		t.Fatal("a nil request needs a sealed env node")
	}
}

// Placement reads the env key a sealed env names from its header: none
// without a sealed env, and none for a box whose header does not parse
// (the create's own checks refuse it). The refusal for a key no node opens
// is a confidential_unavailable that names no key.
func TestSealedEnvKeyARN(t *testing.T) {
	box := sealedBox(t, func(h *envbox.Header) { h.KeyARN = "arn:aws:kms:eu-west-1:111122223333:key/env2" })
	req := CreateSandboxRequest{Image: sealedImage, Confidential: &ConfidentialRequest{SealedEnv: box}}
	if got := req.SealedEnvKeyARN(); got != "arn:aws:kms:eu-west-1:111122223333:key/env2" {
		t.Fatalf("key = %q", got)
	}
	for name, r := range map[string]*CreateSandboxRequest{
		"nil request":     nil,
		"no confidential": {Image: sealedImage},
		"no sealed env":   {Image: sealedImage, Confidential: &ConfidentialRequest{}},
		"a bad header":    {Image: sealedImage, Confidential: &ConfidentialRequest{SealedEnv: []byte("not a box")}},
	} {
		if got := r.SealedEnvKeyARN(); got != "" {
			t.Errorf("%s: key = %q", name, got)
		}
	}
	err := SealedEnvKeyUnavailableError()
	if !errors.Is(err, ErrConfidentialUnavailable) || strings.Contains(err.Error(), "arn:") {
		t.Fatalf("refusal = %v", err)
	}
}

// The owner a box names must be the one its sandbox gets: the caller's.
func TestCheckSealedEnvOwner(t *testing.T) {
	box := sealedBox(t, nil)
	req := &CreateSandboxRequest{Confidential: &ConfidentialRequest{SealedEnv: box}}
	if err := CheckSealedEnvOwner(req, "team:a"); err != nil {
		t.Fatalf("the box's own owner: %v", err)
	}
	if err := CheckSealedEnvOwner(req, "team:b"); !errors.Is(err, ErrInvalidConfidential) || !strings.Contains(err.Error(), "another owner") {
		t.Fatalf("another owner: %v", err)
	}
	if err := CheckSealedEnvOwner(req, ""); !errors.Is(err, ErrInvalidConfidential) {
		t.Fatalf("an operator for a team's box: %v", err)
	}
	if err := CheckSealedEnvOwner(&CreateSandboxRequest{Confidential: &ConfidentialRequest{SealedEnv: []byte("x")}}, ""); !errors.Is(err, ErrInvalidConfidential) {
		t.Fatalf("not a box: %v", err)
	}
	for _, r := range []*CreateSandboxRequest{nil, {}, {Confidential: &ConfidentialRequest{}}} {
		if err := CheckSealedEnvOwner(r, "team:a"); err != nil {
			t.Fatalf("no sealed env: %v", err)
		}
	}
	if err := SealedEnvUnavailableError(); !errors.Is(err, ErrConfidentialUnavailable) || !strings.Contains(err.Error(), "SB_CONFIDENTIAL_ENV_KEY_ARN") {
		t.Fatalf("SealedEnvUnavailableError = %v", err)
	}
}
