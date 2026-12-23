package nodeupgrade

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/releasesig"
)

// checksumsFor is a release's checksums.txt for files, as release.yml
// writes it: each file under its own name and under the tagged copy.
func checksumsFor(version string, files map[string][]byte) []byte {
	var lines []string
	for name, data := range files {
		lines = append(lines, sum(data)+"  "+name, sum(data)+"  "+version+"_"+name)
	}
	sort.Strings(lines)
	return []byte(strings.Join(lines, "\n") + "\n")
}

func signWith(t *testing.T, priv ed25519.PrivateKey, data []byte) []byte {
	t.Helper()
	sig, err := releasesig.Sign(priv, data)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// signedFrom is from with the release's signed checksums.txt beside the
// files, and the signature check on.
func (r *rig) signedFrom(rel releaseFiles, priv ed25519.PrivateKey) Request {
	r.t.Helper()
	req := r.from(rel)
	req.AllowUnsigned = false
	checksums := checksumsFor(rel.version, rel.files(r.t))
	writeFile(r.t, filepath.Join(req.From, releasesig.ChecksumsName), checksums)
	writeFile(r.t, filepath.Join(req.From, releasesig.ChecksumsSigName), signWith(r.t, priv, checksums))
	return req
}

// A release whose checksums.txt the release key signed upgrades, from a
// --from folder and from the release URL; the check says so.
func TestUpgradeChecksTheReleaseSignature(t *testing.T) {
	priv := testKey(t)
	t.Run("from", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		next := newRelease("v0.6.12").withMeta(nil)
		req := r.signedFrom(next, priv)
		// The hashes of the two files may ride along (the rollout's
		// store does that); they are checked as any file's.
		req.SHA256[releasesig.ChecksumsName] = sum([]byte(readFile(t, filepath.Join(req.From, releasesig.ChecksumsName))))
		if _, err := r.u.Run(context.Background(), req); err != nil {
			t.Fatalf("Run: %v\n%s", err, r.out)
		}
		r.assertInstalled(next, next.caddy)
		if !strings.Contains(r.out.String(), "release signature checked") {
			t.Fatalf("output:\n%s", r.out)
		}
	})
	t.Run("release URL", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		next := newRelease("v0.6.12")
		req := r.served(next)
		req.AllowUnsigned = false
		checksums := checksumsFor(next.version, next.files(t))
		base := r.paths.ReleaseURL + "/v0.6.12/"
		r.host.fetch[base+releasesig.ChecksumsName] = checksums
		r.host.fetch[base+releasesig.ChecksumsSigName] = signWith(t, priv, checksums)
		if _, err := r.u.Run(context.Background(), req); err != nil {
			t.Fatalf("Run: %v\n%s", err, r.out)
		}
		r.assertInstalled(next, next.caddy)
		if !slices.Contains(r.host.fetches, base+releasesig.ChecksumsSigName) {
			t.Fatalf("fetched %v", r.host.fetches)
		}
	})
}

// Every way the signature does not cover the request: refused before
// anything is staged or stopped, and the record says why.
func TestUpgradeRefusesFilesTheReleaseDidNotSign(t *testing.T) {
	priv := testKey(t)
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	next := newRelease("v0.6.12")
	for _, tc := range []struct {
		name string
		mut  func(t *testing.T, r *rig, req *Request)
		want string
	}{
		{"no signature", func(t *testing.T, r *rig, req *Request) {
			_ = os.Remove(filepath.Join(req.From, releasesig.ChecksumsSigName))
		}, "checksums.txt.sig is not in"},
		{"no checksums.txt", func(t *testing.T, r *rig, req *Request) {
			_ = os.Remove(filepath.Join(req.From, releasesig.ChecksumsName))
		}, "an aerolvm from before them that sent the files (use a newer aerolvm; a rollout one started keeps its files when applied again, so roll it back, then apply again)"},
		{"another key", func(t *testing.T, r *rig, req *Request) {
			raw := []byte(readFile(t, filepath.Join(req.From, releasesig.ChecksumsName)))
			writeFile(t, filepath.Join(req.From, releasesig.ChecksumsSigName), signWith(t, otherPriv, raw))
		}, "no release key signed it"},
		{"checksums.txt changed after signing", func(t *testing.T, r *rig, req *Request) {
			f := filepath.Join(req.From, releasesig.ChecksumsName)
			writeFile(t, f, []byte(readFile(t, f)+strings.Repeat("0", 64)+"  extra\n"))
		}, "no release key signed it"},
		{"a hash the release does not give", func(t *testing.T, r *rig, req *Request) {
			other := []byte("toolboxd from elsewhere\n")
			writeFile(t, filepath.Join(req.From, "toolboxd_linux_amd64"), other)
			req.SHA256["toolboxd_linux_amd64"] = sum(other)
		}, "is not the"},
		{"another release's checksums", func(t *testing.T, r *rig, req *Request) {
			older := checksumsFor("v0.6.10", next.files(t))
			writeFile(t, filepath.Join(req.From, releasesig.ChecksumsName), older)
			writeFile(t, filepath.Join(req.From, releasesig.ChecksumsSigName), signWith(t, priv, older))
		}, "has no v0.6.12_"},
		{"checksums.txt is not the one the request names", func(t *testing.T, r *rig, req *Request) {
			req.SHA256[releasesig.ChecksumsName] = strings.Repeat("f", 64)
		}, "want ffff"},
		{"no release key built in", func(t *testing.T, r *rig, req *Request) {
			keys := releaseKeys
			releaseKeys = func() ([]ed25519.PublicKey, error) { return nil, errors.New("no keys") }
			t.Cleanup(func() { releaseKeys = keys })
		}, "release keys: no keys"},
		{"oversized signature", func(t *testing.T, r *rig, req *Request) {
			writeFile(t, filepath.Join(req.From, releasesig.ChecksumsSigName), []byte(strings.Repeat("A", releasesig.MaxSigSize+1)))
		}, "is over"},
		{"release URL without a signature", func(t *testing.T, r *rig, req *Request) {
			*req = r.served(next)
			req.AllowUnsigned = false
		}, "404 Not Found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, newRelease("v0.6.11"))
			req := r.signedFrom(next, priv)
			tc.mut(t, r, &req)
			st, err := r.u.Run(context.Background(), req)
			if !errors.Is(err, ErrUnsigned) || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "nothing was changed") {
				t.Fatalf("Run = %v, want ErrUnsigned with %q", err, tc.want)
			}
			if st == nil || st.Phase != PhaseFailed || !strings.Contains(st.Error, tc.want) {
				t.Fatalf("record = %+v", st)
			}
			r.never("stop sandboxd")
			if _, err := os.Stat(filepath.Join(r.paths.StateDir, next.version)); !os.IsNotExist(err) {
				t.Fatalf("files were staged before the signature was checked: %v", err)
			}
			r.assertInstalled(newRelease("v0.6.11"), newRelease("v0.6.11").caddy)
		})
	}
}

// SB_UPGRADE_ALLOW_UNSIGNED=true in the node's env files lets a dev or
// test fleet upgrade its own builds over the API, where no request can
// carry --allow-unsigned. Only "true", in any case, turns the check off:
// "1" or "yes" does not.
func TestNodeSettingAllowsUnsignedUpgrades(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  bool
	}{{"true", true}, {"TRUE", true}, {"1", false}, {"yes", false}, {"", false}} {
		dir := t.TempDir()
		env := filepath.Join(dir, "sandboxd.env")
		writeFile(t, env, []byte("SB_UPGRADE_ALLOW_UNSIGNED="+tc.value+"\n"))
		p, err := ResolvePaths(env, func(string) string { return "" }, nil)
		if err != nil || p.AllowUnsigned != tc.want {
			t.Errorf("%q: AllowUnsigned = %v, %v", tc.value, p.AllowUnsigned, err)
		}
	}

	testKey(t)
	r := newRig(t, newRelease("v0.6.11"))
	next := newRelease("v0.6.12")
	req := r.from(next)
	req.AllowUnsigned = false
	if _, err := r.u.Run(context.Background(), req); !errors.Is(err, ErrUnsigned) || !strings.Contains(err.Error(), "SB_UPGRADE_ALLOW_UNSIGNED=true") {
		t.Fatalf("unsigned without the setting = %v", err)
	}
	r.u.Paths.AllowUnsigned = true
	req.Op = "again"
	if _, err := r.u.Run(context.Background(), req); err != nil {
		t.Fatalf("Run: %v\n%s", err, r.out)
	}
	r.assertInstalled(next, next.caddy)
	if !strings.Contains(r.out.String(), "SB_UPGRADE_ALLOW_UNSIGNED=true on this node") {
		t.Fatalf("output:\n%s", r.out)
	}
}

// A rollback that puts back this node's own previous files needs no
// release signature: the node ran them before. Any other file does.
func TestRollbackToOwnFilesNeedsNoSignature(t *testing.T) {
	priv := testKey(t)
	old, next := newRelease("v0.6.11"), newRelease("v0.6.12")
	r := newRig(t, old)
	if _, err := r.u.Run(context.Background(), r.signedFrom(next, priv)); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, r.out)
	}
	// The rollout's rollback names the files the nodes ran before, with no
	// signed checksums.
	back := r.from(old)
	back.AllowUnsigned, back.Rollback, back.Op = false, true, "back"
	if _, err := r.u.Run(context.Background(), back); err != nil {
		t.Fatalf("rollback: %v\n%s", err, r.out)
	}
	r.assertInstalled(old, old.caddy)
	if !strings.Contains(r.out.String(), "own previous files") {
		t.Fatalf("output:\n%s", r.out)
	}

	// Forward again, then a "rollback" to files this node never ran.
	if _, err := r.u.Run(context.Background(), r.signedFrom(next, priv)); err != nil {
		t.Fatalf("upgrade again: %v\n%s", err, r.out)
	}
	strange := old
	strange.toolboxd = []byte("a toolboxd this node never ran\n")
	bad := r.from(strange)
	bad.AllowUnsigned, bad.Rollback, bad.Op = false, true, "strange"
	if _, err := r.u.Run(context.Background(), bad); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("rollback to strange files = %v, want ErrUnsigned", err)
	}
	r.assertInstalled(next, next.caddy)
}

// ownPrevFiles: a file with no installed path, or one the upgrade keeps
// as the operator's own, is never one of the node's own previous files.
func TestOwnPrevFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sandboxd")
	writeFile(t, path+".prev", []byte("before"))
	for _, tc := range []struct {
		name  string
		files []FileState
		want  bool
	}{
		{"own prev", []FileState{{Path: path, Changed: true, SHA256: sum([]byte("before"))}}, true},
		{"unchanged", []FileState{{Path: path, SHA256: sum([]byte("other"))}}, true},
		{"other bytes", []FileState{{Path: path, Changed: true, SHA256: sum([]byte("other"))}}, false},
		{"no prev", []FileState{{Path: filepath.Join(dir, "none"), Changed: true, SHA256: sum([]byte("before"))}}, false},
		{"no path", []FileState{{Role: roleRelease, SHA256: sum([]byte("{}"))}}, false},
		{"not plain", []FileState{{Path: path, Changed: true, notPlain: true, SHA256: sum([]byte("before"))}}, false},
	} {
		if got := ownPrevFiles(&State{Files: tc.files}); got != tc.want {
			t.Errorf("%s: ownPrevFiles = %v", tc.name, got)
		}
	}
}

// --allow-unsigned is a hand-run flag: Args carries it to the launched
// upgrader, and validate takes the two checksum files without a role.
func TestAllowUnsignedAndChecksumFilesInRequests(t *testing.T) {
	req := Request{Version: "v0.6.12", AllowUnsigned: true, SHA256: map[string]string{
		"sandboxd_linux_amd64": strings.Repeat("a", 64), "toolboxd_linux_amd64": strings.Repeat("b", 64),
		releasesig.ChecksumsName: strings.Repeat("c", 64), releasesig.ChecksumsSigName: strings.Repeat("d", 64),
	}}
	if !slices.Contains(req.Args(), "--allow-unsigned") {
		t.Fatalf("Args = %v", req.Args())
	}
	specs, err := req.validate("linux", "amd64")
	if err != nil || len(specs) != 2 {
		t.Fatalf("validate = %v, %v", specs, err)
	}
	req.SHA256[releasesig.ChecksumsSigName] = "nope"
	if _, err := req.validate("linux", "amd64"); err == nil {
		t.Fatal("a bad hash for the signature file was taken")
	}
	if slices.Contains((Request{Version: "v1.0.0"}).Args(), "--allow-unsigned") {
		t.Fatal("--allow-unsigned without AllowUnsigned")
	}
}

// checkSigned: a file named with the requested version's tag is checked
// under that name; one named with another version's tag is not this
// release's.
func TestCheckSignedTaggedNames(t *testing.T) {
	h := strings.Repeat("a", 64)
	signed := map[string]string{"sandboxd_linux_amd64": h, "v0.7.15_sandboxd_linux_amd64": h}
	for _, tc := range []struct {
		asset string
		ok    bool
	}{
		{"sandboxd_linux_amd64", true},
		{"v0.7.15_sandboxd_linux_amd64", true},
		{"v0.7.14_sandboxd_linux_amd64", false},
	} {
		err := checkSigned(signed, fileSpec{asset: tc.asset, sha256: h}, "v0.7.15")
		if (err == nil) != tc.ok {
			t.Errorf("%s: checkSigned = %v", tc.asset, err)
		}
	}
}

// A --from folder that lacks checksums.txt or its signature gets it from
// the node's release URL: what an aerolvm from before signed checksums
// sends, or an install.sh from before it hands over. The release key's
// signature is still checked, so the URL adds no trust: a signature for
// other bytes, or none there either, is refused.
func TestSignedChecksumsMissingFromTheFolderComeFromTheReleaseURL(t *testing.T) {
	priv := testKey(t)
	next := newRelease("v0.6.12").withMeta(nil)
	urlOf := func(r *rig, name string) string { return r.paths.ReleaseURL + "/" + next.version + "/" + name }
	cases := []struct {
		name    string
		missing []string          // removed from --from
		served  func(*rig) []byte // the release URL's checksums.txt.sig; nil: none
		wantErr string
	}{
		{name: "signature", missing: []string{releasesig.ChecksumsSigName},
			served: func(r *rig) []byte { return signWith(t, priv, checksumsFor(next.version, next.files(t))) }},
		{name: "both", missing: []string{releasesig.ChecksumsName, releasesig.ChecksumsSigName},
			served: func(r *rig) []byte { return signWith(t, priv, checksumsFor(next.version, next.files(t))) }},
		{name: "a signature over other bytes", missing: []string{releasesig.ChecksumsSigName},
			served:  func(r *rig) []byte { return signWith(t, priv, []byte("other\n")) },
			wantErr: "no release key signed it"},
		{name: "nowhere", missing: []string{releasesig.ChecksumsSigName},
			wantErr: "checksums.txt.sig is not in "},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, newRelease("v0.6.11"))
			req := r.signedFrom(next, priv)
			req.SkipHostApply = true
			r.host.fetch[urlOf(r, releasesig.ChecksumsName)] = checksumsFor(next.version, next.files(t))
			if tc.served != nil {
				r.host.fetch[urlOf(r, releasesig.ChecksumsSigName)] = tc.served(r)
			}
			for _, name := range tc.missing {
				if err := os.Remove(filepath.Join(req.From, name)); err != nil {
					t.Fatal(err)
				}
			}
			_, err := r.u.Run(context.Background(), req)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("Run: %v\n%s", err, r.out)
				}
				r.assertInstalled(next, next.caddy)
				if !strings.Contains(r.out.String(), "checksums.txt.sig is not in "+req.From+"; read it from "+urlOf(r, releasesig.ChecksumsSigName)) {
					t.Fatalf("the log does not say where the signature came from:\n%s", r.out)
				}
				return
			}
			if !errors.Is(err, ErrUnsigned) || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			r.assertInstalled(newRelease("v0.6.11"), newRelease("v0.6.11").caddy)
		})
	}
	t.Run("no release URL", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		r.u.Paths.ReleaseURL = ""
		req := r.signedFrom(next, priv)
		if err := os.Remove(filepath.Join(req.From, releasesig.ChecksumsSigName)); err != nil {
			t.Fatal(err)
		}
		if _, err := r.u.Run(context.Background(), req); !errors.Is(err, ErrUnsigned) || !strings.Contains(err.Error(), "no release URL is set") {
			t.Fatalf("err = %v", err)
		}
	})
}
