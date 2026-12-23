package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/ringwire"
	"github.com/aerol-ai/microvm/pkg/secrets"
	"github.com/aerol-ai/microvm/pkg/secrets/pkcs11"
)

// garbleWraps is a key store whose new wraps open to nothing.
type garbleWraps struct{ *secrets.FakeKMS }

func (g garbleWraps) Wrap(ctx context.Context, dek []byte, encCtx map[string]string) ([]byte, error) {
	w, err := g.FakeKMS.Wrap(ctx, dek, encCtx)
	if len(w) > 0 {
		w[len(w)-1] ^= 0xff
	}
	return w, err
}

// shape is the ring's keys, ids and states, as the operator checks them.
func shape(t *testing.T, raw []byte) string {
	t.Helper()
	id, err := ringwire.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return id.Shape
}

// TestKeyRewrapOut is the operator's rewrap Job (Phase 4a.1, review P2-2):
// it rewraps the read-only file it is given, with the mode bits a Secret
// mount has, writes the new file only to --out, and the new file is the
// same ring.
func TestKeyRewrapOut(t *testing.T) {
	ctx := context.Background()
	dir, env, fake := keyEnv(t, map[string]string{"SB_CREDENTIAL_KEY_CUSTODY": "wrapped"})
	wrapped := filepath.Join(dir, "credential_encryption.key.wrapped")
	if _, err := runKey(t, "wrap", "--generate", "--env-file", env); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wrapped, 0o644); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(wrapped)
	outPath := filepath.Join(dir, "termination-log")
	out, err := runKey(t, "rewrap", "--out", outPath, "--env-file", env)
	if err != nil || !strings.Contains(out, "written to "+outPath) {
		t.Fatalf("rewrap --out = %q %v", out, err)
	}
	if after, _ := os.ReadFile(wrapped); !bytes.Equal(after, before) {
		t.Fatal("rewrap --out changed its input")
	}
	raw, err := os.ReadFile(outPath)
	if err != nil || len(raw) > secrets.TerminationMessageLimit {
		t.Fatalf("output %d bytes, %v", len(raw), err)
	}
	orig, _ := secrets.ParseWrappedKeyFile(before, wrapped)
	nf, err := secrets.ParseWrappedKeyFile(raw, outPath)
	if err != nil || shape(t, before) != shape(t, raw) || bytes.Equal(nf.Wrapped, orig.Wrapped) || nf.KeyRef != "alias/aerolvm" {
		t.Fatalf("new file = %+v %v", nf, err)
	}
	k1, err1 := secrets.UnwrapServerKey(ctx, fake, orig)
	k2, err2 := secrets.UnwrapServerKey(ctx, fake, nf)
	if err1 != nil || err2 != nil || !bytes.Equal(k1, k2) {
		t.Fatalf("the new file opens to another key: %v %v", err1, err2)
	}

	// Refusals, each before anything is written.
	swap := func(w secrets.DataKeyWrapper) {
		openKeyStore = func(context.Context, config.Config) (secrets.DataKeyWrapper, *pkcs11.Info, func(), error) {
			return w, nil, func() {}, nil
		}
	}
	other, _ := secrets.NewFakeKMS()
	for _, tc := range []struct {
		name string
		w    secrets.DataKeyWrapper
		out  string
		want string
	}{
		{"a key store that cannot open the ring", other, filepath.Join(dir, "a"), "server-key ring key 0"},
		{"a new wrapping that does not open", garbleWraps{fake}, filepath.Join(dir, "b"), "verify the new wrapping"},
		{"nowhere to write", fake, filepath.Join(dir, "no", "such", "dir"), "no such file"},
	} {
		swap(tc.w)
		if _, err := runKey(t, "rewrap", "--out", tc.out, "--env-file", env); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
		if _, err := os.Stat(tc.out); err == nil && tc.want != "no such file" {
			t.Errorf("%s: wrote %s", tc.name, tc.out)
		}
	}
	swap(fake)
	if err := os.WriteFile(wrapped, []byte("nope"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := runKey(t, "rewrap", "--out", outPath, "--env-file", env); err == nil {
		t.Fatal("a file that is not a ring was rewrapped")
	}
	if err := os.Rename(wrapped, wrapped+".gone"); err != nil {
		t.Fatal(err)
	}
	if _, err := runKey(t, "rewrap", "--out", outPath, "--env-file", env); err == nil || !strings.Contains(err.Error(), "read wrapped data ring") {
		t.Fatalf("no input = %v", err)
	}
}

// A ring with more old keys than a termination message holds is refused,
// with what to do: retire old keys first.
func TestKeyRewrapOutTooBig(t *testing.T) {
	dir, env, _ := keyEnv(t, map[string]string{"SB_CREDENTIAL_KEY_CUSTODY": "wrapped"})
	if _, err := runKey(t, "wrap", "--generate", "--env-file", env); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "termination-log")
	for id := 0; ; id++ {
		if _, err := runKey(t, "rewrap", "--out", outPath, "--env-file", env); err != nil {
			if !strings.Contains(err.Error(), "retire the ring's old keys first") {
				t.Fatalf("after %d rotations: %v", id, err)
			}
			if id < 30 {
				t.Fatalf("refused after only %d rotations", id)
			}
			return
		}
		if id > 200 {
			t.Fatal("never refused")
		}
		for _, step := range [][]string{{"--stage"}, {"--promote"}, {"--retire", strconv.Itoa(id)}} {
			if _, err := runKey(t, append([]string{"rotate", "--env-file", env}, step...)...); err != nil {
				t.Fatalf("rotation %d %v: %v", id, step, err)
			}
		}
	}
}

// TestKeyRefusesTheOperatorsCopy: on a node whose data ring is the
// operator's copy, `key rewrap` and `key rotate` change nothing and say
// where the change is made instead.
func TestKeyRefusesTheOperatorsCopy(t *testing.T) {
	dir, env, _ := keyEnv(t, map[string]string{"SB_CREDENTIAL_KEY_CUSTODY": "wrapped", "SB_CREDENTIAL_KEY_WRAPPED_SOURCE": "/etc/aerolvm/data-ring-live/wrapped"})
	if _, err := runKey(t, "wrap", "--generate", "--env-file", env); err != nil {
		t.Fatal(err)
	}
	wrapped := filepath.Join(dir, "credential_encryption.key.wrapped")
	before, _ := os.ReadFile(wrapped)
	for _, args := range [][]string{{"rewrap"}, {"rotate", "--stage"}} {
		_, err := runKey(t, append(args, "--env-file", env)...)
		if err == nil || !strings.Contains(err.Error(), "operator's copy") || !strings.Contains(err.Error(), "rewrapGeneration") {
			t.Fatalf("%v = %v", args, err)
		}
	}
	if after, _ := os.ReadFile(wrapped); !bytes.Equal(after, before) {
		t.Fatal("a refused command changed the key file")
	}
	// The Job's own form still runs: it writes elsewhere.
	if _, err := runKey(t, "rewrap", "--out", filepath.Join(dir, "out"), "--env-file", env); err != nil {
		t.Fatal(err)
	}
}
