package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/fleetticket"
	"github.com/aerol-ai/microvm/pkg/signing"
)

var t0 = time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)

func run(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := mainCode(args, &stdout, &stderr, func() time.Time { return t0 })
	return code, stdout.String(), stderr.String()
}

// A key made with -genkey signs tickets the cell takes with the printed
// SB_FLEET_TICKET_KEY: the one round trip a lab needs.
func TestGenKeyAndSign(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "region.pem")
	code, out, errOut := run("-genkey", keyFile)
	if code != 0 || errOut != "" {
		t.Fatalf("genkey = %d %q", code, errOut)
	}
	pub, err := config.ParseFleetTicketKey(strings.TrimSpace(out))
	if err != nil {
		t.Fatalf("the printed key is not an SB_FLEET_TICKET_KEY: %v", err)
	}
	if fi, err := os.Stat(keyFile); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", fi, err)
	}
	if code, _, errOut := run("-genkey", keyFile); code != 1 || !strings.Contains(errOut, "exists") {
		t.Fatalf("genkey over an existing file = %d %q", code, errOut)
	}
	keys, err := signing.NewKeySet(pub)
	if err != nil {
		t.Fatal(err)
	}

	body := filepath.Join(dir, "body.json")
	if err := os.WriteFile(body, []byte(`{"version":"v0.7.14"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	fileSum := sha256.Sum256([]byte("release"))
	for _, tc := range []struct {
		name     string
		args     []string
		wantPath string
		wantBody [sha256.Size]byte
	}{
		{"no body", []string{"POST", "/v1/cluster/nodes/w-1/drain"}, "/v1/cluster/nodes/w-1/drain", sha256.Sum256(nil)},
		{"a body and a query", []string{"-body", body, "POST", "/v1/cluster/upgrade?driver=operator"}, "/v1/cluster/upgrade?driver=operator", sha256.Sum256([]byte(`{"version":"v0.7.14"}`))},
		{"an upload's hash", []string{"-body-sha256", hex.EncodeToString(fileSum[:]), "PUT", "/v1/cluster/upgrade/files/" + hex.EncodeToString(fileSum[:])}, "/v1/cluster/upgrade/files/" + hex.EncodeToString(fileSum[:]), fileSum},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"-key", keyFile, "-cell", "lab-1", "-action", "node.drain", "-actor", "ana@aerol.ai", "-reason", "lab run", "-life", "90s"}, tc.args...)
			code, out, errOut := run(args...)
			if code != 0 {
				t.Fatalf("sign = %d %q", code, errOut)
			}
			bearer, ok := strings.CutPrefix(strings.TrimSpace(out), "Bearer ")
			if !ok {
				t.Fatalf("output %q", out)
			}
			tk, _, err := fleetticket.Parse(keys, bearer)
			if err != nil {
				t.Fatal(err)
			}
			if tk.Cell != "lab-1" || tk.Action != "node.drain" || tk.Actor != "ana@aerol.ai" || tk.Reason != "lab run" ||
				tk.Method != tc.args[len(tc.args)-2] || tk.Path != tc.wantPath || tk.BodySHA256 != tc.wantBody ||
				!tk.IssuedAt.Equal(t0) || tk.ExpiresAt.Sub(tk.IssuedAt) != 90*time.Second {
				t.Fatalf("ticket = %+v", tk)
			}
		})
	}
}

func TestErrors(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "region.pem")
	if code, _, _ := run("-genkey", keyFile); code != 0 {
		t.Fatal("genkey")
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecDER, _ := x509.MarshalPKCS8PrivateKey(ec)
	ecFile := filepath.Join(dir, "ec.pem")
	_ = os.WriteFile(ecFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER}), 0o600)
	notPEM := filepath.Join(dir, "not.pem")
	_ = os.WriteFile(notPEM, []byte("hello"), 0o600)
	badDER := filepath.Join(dir, "bad.pem")
	_ = os.WriteFile(badDER, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")}), 0o600)
	sign := func(key string, extra ...string) []string {
		return append([]string{"-key", key, "-cell", "lab-1", "-action", "node.drain", "-actor", "ana", "-reason", "lab"}, extra...)
	}
	for _, tc := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"no arguments", nil, 2, "usage"},
		{"both modes", []string{"-genkey", "x", "-key", keyFile, "POST", "/v1/x"}, 2, "usage"},
		{"a request with no path", sign(keyFile, "POST"), 2, "usage"},
		{"an unknown flag", []string{"-nope"}, 2, "flag provided but not defined"},
		{"genkey into a missing folder", []string{"-genkey", filepath.Join(dir, "no", "k.pem")}, 1, "no such file"},
		{"no key file", sign(filepath.Join(dir, "none.pem"), "POST", "/v1/x"), 1, "no such file"},
		{"not PEM", sign(notPEM, "POST", "/v1/x"), 1, "not a PKCS#8 PEM"},
		{"not PKCS#8", sign(badDER, "POST", "/v1/x"), 1, "asn1"},
		{"a P-256 key", sign(ecFile, "POST", "/v1/x"), 1, "fleet tickets are Ed25519"},
		{"a full URL", sign(keyFile, "POST", "https://cell.example/v1/x"), 1, "not a request path"},
		{"not a path", sign(keyFile, "POST", "v1/x"), 1, "not a request path"},
		{"both body flags", sign(keyFile, "-body", keyFile, "-body-sha256", strings.Repeat("ab", 32), "POST", "/v1/x"), 1, "not both"},
		{"a short hash", sign(keyFile, "-body-sha256", "abcd", "PUT", "/v1/x"), 1, "64 hex digits"},
		{"no body file", sign(keyFile, "-body", filepath.Join(dir, "none.json"), "POST", "/v1/x"), 1, "no such file"},
		{"a bad cell", append([]string{"-key", keyFile, "-cell", "Lab 1", "-action", "node.drain", "-actor", "a", "-reason", "r"}, "POST", "/v1/x"), 1, "cell must be"},
		{"no reason", append([]string{"-key", keyFile, "-cell", "lab-1", "-action", "node.drain", "-actor", "a"}, "POST", "/v1/x"), 1, "reason must be"},
	} {
		code, _, errOut := run(tc.args...)
		if code != tc.code || !strings.Contains(errOut, tc.want) {
			t.Errorf("%s: %d %q, want %d and %q", tc.name, code, errOut, tc.code, tc.want)
		}
	}
}
