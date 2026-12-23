package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/releasesig"
	"github.com/aerol-ai/microvm/internal/rootswap"
)

const (
	testVersion = "v9.9.9"
	sumA        = "1111111111111111111111111111111111111111111111111111111111111111"
	sumB        = "2222222222222222222222222222222222222222222222222222222222222222"
	digA        = "sha256:" + sumA
	digB        = "sha256:" + sumB
)

// fixture is one release's inputs: a key, its public keys file, and a
// checksums.txt in the shape the release writes, untagged and tagged.
type fixture struct {
	dir, key, pub, checksums string
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	dir := t.TempDir()
	f := fixture{
		dir:       dir,
		key:       filepath.Join(dir, "release.key"),
		pub:       filepath.Join(dir, "release-keys.pub"),
		checksums: filepath.Join(dir, "checksums.txt"),
	}
	pub := writeKey(t, f.key)
	write(t, f.pub, append([]byte("AerolVM release key (test)\n\n"), rootswap.MarshalPublicKey(pub)...))
	write(t, f.checksums, []byte(sumA+"  sandboxd_linux_amd64\n"+sumA+"  "+testVersion+"_sandboxd_linux_amd64\n"))
	return f
}

func writeKey(t *testing.T, path string) ed25519.PublicKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	write(t, path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	return pub
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func run(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := mainCode(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func (f fixture) signArgs(out string, extra ...string) []string {
	return append([]string{"-key", f.key, "-version", testVersion, "-checksums", f.checksums, "-out", out,
		"-image", "aerolvm=" + digA, "-image", "aerolvm-edge=" + digB}, extra...)
}

func (f fixture) verifyArgs(dir string) []string {
	return []string{"-verify", f.pub, "-version", testVersion, "-checksums", f.checksums, "-dir", dir}
}

// The release's round trip: sign, then the check nodes and the operator
// make, against the public keys file. The files hold what releasesig reads.
func TestSignThenVerify(t *testing.T) {
	f := newFixture(t)
	out := filepath.Join(f.dir, "signed", "nested")
	code, stdout, stderr := run(f.signArgs(out)...)
	if code != 0 {
		t.Fatalf("sign: exit %d: %s", code, stderr)
	}
	for _, want := range []string{
		"signed checksums.txt: 2 files, sha256 ",
		"signed release-images.json: v9.9.9, aerolvm=" + digA + ",aerolvm-edge=" + digB + "\n",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("sign printed %q, want %q in it", stdout, want)
		}
	}
	code, stdout, stderr = run(f.verifyArgs(out)...)
	if code != 0 {
		t.Fatalf("verify: exit %d: %s", code, stderr)
	}
	if want := "ok checksums.txt: 2 files\nok release-images.json: v9.9.9, aerolvm=" + digA + ",aerolvm-edge=" + digB + "\n"; stdout != want {
		t.Errorf("verify printed %q, want %q", stdout, want)
	}

	// What it wrote is what nodes and the operator read, by releasesig.
	read := func(name string) []byte {
		raw, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	pubRaw, err := os.ReadFile(f.pub)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := rootswap.ParseKeys(pubRaw)
	if err != nil {
		t.Fatal(err)
	}
	sums, _ := os.ReadFile(f.checksums)
	if _, err := releasesig.VerifyChecksums(keys, sums, read(releasesig.ChecksumsSigName)); err != nil {
		t.Errorf("VerifyChecksums: %v", err)
	}
	list, err := releasesig.VerifyImages(keys, read(releasesig.ImagesName), read(releasesig.ImagesSigName), testVersion)
	if err != nil {
		t.Fatalf("VerifyImages: %v", err)
	}
	if len(list.Digests) != 2 || list.Digests["aerolvm"] != digA || list.Digests["aerolvm-edge"] != digB {
		t.Errorf("signed list = %v", list.Digests)
	}
	var raw map[string]any
	if err := json.Unmarshal(read(releasesig.ImagesName), &raw); err != nil || raw["kind"] != releasesig.ImagesKind {
		t.Errorf("release-images.json = %v (%v)", raw, err)
	}
	for _, name := range []string{releasesig.ChecksumsSigName, releasesig.ImagesName, releasesig.ImagesSigName} {
		st, err := os.Stat(filepath.Join(out, name))
		if err != nil {
			t.Fatal(err)
		}
		// The umask may take bits away, never add them: no write for others.
		if perm := st.Mode().Perm(); perm&0o022 != 0 || perm&0o400 == 0 {
			t.Errorf("%s has mode %v; want a release file, owner-written", name, perm)
		}
	}
	// A second run writes over the first: a rerun of the release job.
	if code, _, stderr := run(f.signArgs(out)...); code != 0 {
		t.Fatalf("sign again: exit %d: %s", code, stderr)
	}
}

func TestUsage(t *testing.T) {
	f := newFixture(t)
	out := filepath.Join(f.dir, "out")
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"nothing", nil},
		{"unknown flag", []string{"-nope"}},
		{"an -image with no =", append(f.signArgs(out), "-image", "aerolvm")},
		{"an -image with no digest", append(f.signArgs(out), "-image", "aerolvm-runtime=")},
		{"an -image given twice", append(f.signArgs(out), "-image", "aerolvm="+digB)},
		{"a file argument", append(f.signArgs(out), "extra")},
		{"no version", []string{"-key", f.key, "-checksums", f.checksums, "-out", out, "-image", "aerolvm=" + digA}},
		{"no checksums", []string{"-key", f.key, "-version", testVersion, "-out", out, "-image", "aerolvm=" + digA}},
		{"no mode", []string{"-version", testVersion, "-checksums", f.checksums, "-out", out}},
		{"both modes", append(f.signArgs(out), "-verify", f.pub)},
		{"sign with no -out", []string{"-key", f.key, "-version", testVersion, "-checksums", f.checksums, "-image", "aerolvm=" + digA}},
		{"sign with -dir", append(f.signArgs(out), "-dir", out)},
		{"verify with no -dir", []string{"-verify", f.pub, "-version", testVersion, "-checksums", f.checksums}},
		{"verify with -out", append(f.verifyArgs(out), "-out", out)},
		{"verify with -image", append(f.verifyArgs(out), "-image", "aerolvm="+digA)},
	} {
		code, _, stderr := run(tc.args...)
		if code != 2 || stderr == "" {
			t.Errorf("%s: exit %d, stderr %q; want 2 and a usage message", tc.name, code, stderr)
		}
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Errorf("a usage error wrote %s: %v", out, err)
	}
}

// Each refusal leaves no file behind: a run that fails signs nothing.
func TestSignRefuses(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, f fixture) []string
		want  string
	}{
		{"no image", func(t *testing.T, f fixture) []string {
			return []string{"-key", f.key, "-version", testVersion, "-checksums", f.checksums, "-out", filepath.Join(f.dir, "out")}
		}, "names no image"},
		{"a version that is not a tag", func(t *testing.T, f fixture) []string {
			a := f.signArgs(filepath.Join(f.dir, "out"))
			a[3] = "9.9.9"
			return a
		}, "is not a release tag"},
		{"a digest that is not sha256", func(t *testing.T, f fixture) []string {
			return append(f.signArgs(filepath.Join(f.dir, "out")), "-image", "aerolvm-runtime=sha256:abc")
		}, "is not sha256:<64 hex>"},
		{"a name that is not an image's", func(t *testing.T, f fixture) []string {
			return append(f.signArgs(filepath.Join(f.dir, "out")), "-image", "ghcr.io/aerol-ai/aerolvm-runtime="+digA)
		}, "is not an image name"},
		{"no checksums.txt", func(t *testing.T, f fixture) []string {
			if err := os.Remove(f.checksums); err != nil {
				t.Fatal(err)
			}
			return f.signArgs(filepath.Join(f.dir, "out"))
		}, "no such file"},
		{"a checksums.txt too big to be one", func(t *testing.T, f fixture) []string {
			write(t, f.checksums, bytes.Repeat([]byte("x"), releasesig.MaxChecksumsSize+1))
			return f.signArgs(filepath.Join(f.dir, "out"))
		}, "is over"},
		{"a checksums.txt a node cannot read", func(t *testing.T, f fixture) []string {
			write(t, f.checksums, []byte("<html>404</html>\n"))
			return f.signArgs(filepath.Join(f.dir, "out"))
		}, "line 1"},
		{"another release's checksums.txt", func(t *testing.T, f fixture) []string {
			write(t, f.checksums, []byte(sumA+"  sandboxd_linux_amd64\n"+sumA+"  v9.9.8_sandboxd_linux_amd64\n"))
			return f.signArgs(filepath.Join(f.dir, "out"))
		}, "names no v9.9.9_ file"},
		{"no key file", func(t *testing.T, f fixture) []string {
			if err := os.Remove(f.key); err != nil {
				t.Fatal(err)
			}
			return f.signArgs(filepath.Join(f.dir, "out"))
		}, "no such file"},
		{"a key file with no key", func(t *testing.T, f fixture) []string {
			write(t, f.key, []byte("not a key\n"))
			return f.signArgs(filepath.Join(f.dir, "out"))
		}, "release.key: no PRIVATE KEY block"},
		{"an out path that is a file", func(t *testing.T, f fixture) []string {
			out := filepath.Join(f.dir, "out")
			write(t, out, []byte("a file"))
			return f.signArgs(filepath.Join(out, "below"))
		}, "not a directory"},
		{"a checksums.txt that is a folder", func(t *testing.T, f fixture) []string {
			if err := os.Remove(f.checksums); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(f.checksums, 0o755); err != nil {
				t.Fatal(err)
			}
			return f.signArgs(filepath.Join(f.dir, "out"))
		}, "is a directory"},
		// Read-only, so the first write fails and none is left behind.
		{"an out folder it cannot write", func(t *testing.T, f fixture) []string {
			if os.Geteuid() == 0 {
				t.Skip("root writes to a read-only folder")
			}
			out := filepath.Join(f.dir, "out")
			if err := os.Mkdir(out, 0o555); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(out, 0o755) })
			return f.signArgs(out)
		}, "permission denied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			args := tc.setup(t, f)
			code, stdout, stderr := run(args...)
			if code != 1 || !strings.Contains(stderr, tc.want) {
				t.Fatalf("exit %d, stderr %q; want 1 and %q", code, stderr, tc.want)
			}
			if stdout != "" {
				t.Errorf("a refused run printed %q", stdout)
			}
			for _, name := range []string{releasesig.ChecksumsSigName, releasesig.ImagesName, releasesig.ImagesSigName} {
				if _, err := os.Stat(filepath.Join(f.dir, "out", name)); err == nil {
					t.Errorf("a refused run wrote %s", name)
				}
			}
		})
	}
}

func TestVerifyRefuses(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, f fixture, signed string) []string
		want  string
	}{
		{"no keys file", func(t *testing.T, f fixture, signed string) []string {
			if err := os.Remove(f.pub); err != nil {
				t.Fatal(err)
			}
			return f.verifyArgs(signed)
		}, "no such file"},
		{"a keys file with no key", func(t *testing.T, f fixture, signed string) []string {
			write(t, f.pub, []byte("no blocks here\n"))
			return f.verifyArgs(signed)
		}, "holds no PUBLIC KEY block"},
		{"a keys file with a private key", func(t *testing.T, f fixture, signed string) []string {
			raw, _ := os.ReadFile(f.key)
			write(t, f.pub, raw)
			return f.verifyArgs(signed)
		}, "want PUBLIC KEY"},
		{"a key that did not sign it", func(t *testing.T, f fixture, signed string) []string {
			other := filepath.Join(f.dir, "other.key")
			write(t, f.pub, rootswap.MarshalPublicKey(writeKey(t, other)))
			return f.verifyArgs(signed)
		}, "no release key signed it"},
		{"a changed checksums.txt", func(t *testing.T, f fixture, signed string) []string {
			write(t, f.checksums, []byte(sumB+"  sandboxd_linux_amd64\n"+sumA+"  "+testVersion+"_sandboxd_linux_amd64\n"))
			return f.verifyArgs(signed)
		}, "checksums.txt: no release key signed it"},
		{"no checksums.txt", func(t *testing.T, f fixture, signed string) []string {
			if err := os.Remove(f.checksums); err != nil {
				t.Fatal(err)
			}
			return f.verifyArgs(signed)
		}, "no such file"},
		{"no checksums.txt.sig", func(t *testing.T, f fixture, signed string) []string {
			if err := os.Remove(filepath.Join(signed, releasesig.ChecksumsSigName)); err != nil {
				t.Fatal(err)
			}
			return f.verifyArgs(signed)
		}, "checksums.txt.sig: no such file"},
		{"a signature file too big to be one", func(t *testing.T, f fixture, signed string) []string {
			write(t, filepath.Join(signed, releasesig.ImagesSigName), bytes.Repeat([]byte("A"), releasesig.MaxSigSize+1))
			return f.verifyArgs(signed)
		}, "is over"},
		{"no image list", func(t *testing.T, f fixture, signed string) []string {
			if err := os.Remove(filepath.Join(signed, releasesig.ImagesName)); err != nil {
				t.Fatal(err)
			}
			return f.verifyArgs(signed)
		}, "release-images.json: no such file"},
		{"no image list signature", func(t *testing.T, f fixture, signed string) []string {
			if err := os.Remove(filepath.Join(signed, releasesig.ImagesSigName)); err != nil {
				t.Fatal(err)
			}
			return f.verifyArgs(signed)
		}, "release-images.json.sig: no such file"},
		{"a changed image list", func(t *testing.T, f fixture, signed string) []string {
			p := filepath.Join(signed, releasesig.ImagesName)
			raw, _ := os.ReadFile(p)
			write(t, p, bytes.Replace(raw, []byte(sumA), []byte(sumB), 1))
			return f.verifyArgs(signed)
		}, "release-images.json: no release key signed it"},
		{"another version's list", func(t *testing.T, f fixture, signed string) []string {
			a := f.verifyArgs(signed)
			a[3] = "v9.9.8"
			return a
		}, "is v9.9.9's, not v9.9.8's"},
		{"checksums.txt's signature on the image list", func(t *testing.T, f fixture, signed string) []string {
			sums, _ := os.ReadFile(f.checksums)
			write(t, filepath.Join(signed, releasesig.ImagesName), sums)
			sig, _ := os.ReadFile(filepath.Join(signed, releasesig.ChecksumsSigName))
			write(t, filepath.Join(signed, releasesig.ImagesSigName), sig)
			return f.verifyArgs(signed)
		}, "release-images.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			signed := filepath.Join(f.dir, "signed")
			if code, _, stderr := run(f.signArgs(signed)...); code != 0 {
				t.Fatalf("sign: %s", stderr)
			}
			code, stdout, stderr := run(tc.setup(t, f, signed)...)
			if code != 1 || !strings.Contains(stderr, tc.want) {
				t.Fatalf("exit %d, stderr %q; want 1 and %q", code, stderr, tc.want)
			}
			if stdout != "" {
				t.Errorf("a failed check printed %q", stdout)
			}
		})
	}
}

// The key aerolvm-rootd-sign -genkey writes, which the release secret holds,
// is the key this tool reads.
func TestReadsTheRootdKey(t *testing.T) {
	f := newFixture(t)
	raw, err := os.ReadFile(f.key)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := readPrivateKey(f.key)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := releasesig.ParsePrivateKey(raw)
	if !bytes.Equal(priv, want) {
		t.Fatal("readPrivateKey read another key than releasesig.ParsePrivateKey")
	}
}

func TestImageFlags(t *testing.T) {
	f := imageFlags{}
	if f.String() != "" {
		t.Errorf("empty String = %q", f.String())
	}
	for _, v := range []string{"b=" + digB, "a=" + digA} {
		if err := f.Set(v); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := f.String(), "a="+digA+",b="+digB; got != want {
		t.Errorf("String = %q, want %q (sorted)", got, want)
	}
	for _, bad := range []string{"", "a", "=" + digA, "c=", "a=" + digB} {
		if err := f.Set(bad); err == nil {
			t.Errorf("Set(%q) took it", bad)
		}
	}
}
