package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The release's checksums.txt and its signature travel with every source
// (release URL, --from folder, bundle) so the nodes can check the
// signature; aerolvm does not check it (the key set is the root helper's,
// which this cross-platform CLI does not link). A source without the
// signature is sent with a warning: an older cluster still upgrades to an
// older release, and a node that checks signatures refuses it.
func TestSignedChecksumsTravelWithEverySource(t *testing.T) {
	ctx := context.Background()
	r := newFakeReleases(t)
	publishStd(r)
	f := &releaseFetcher{base: r.base(), client: r.srv.Client()}

	t.Run("release URL", func(t *testing.T) {
		set, err := f.loadReleaseSource(ctx, "v0.6.13", nil)
		if err != nil {
			t.Fatal(err)
		}
		if set.signed[checksumsName] != sha(r.files["v0.6.13"][checksumsName]) ||
			set.signed[checksumsSigName] != sha(r.files["v0.6.13"][checksumsSigName]) {
			t.Fatalf("signed = %v", set.signed)
		}
		if _, ok := set.files[checksumsSigName]; ok {
			t.Fatal("the signature is in files, which the node installs")
		}
	})

	t.Run("release URL without a signature", func(t *testing.T) {
		r.mu.Lock()
		delete(r.files["v0.6.12"], checksumsSigName)
		r.mu.Unlock()
		h := newHarness(t)
		h.env["AEROLVM_RELEASE_URL"] = r.base()
		set, err := h.app.loadSource(ctx, &commonFlags{}, "", "", "v0.6.12", nil)
		if err != nil || set.signed != nil {
			t.Fatalf("set = %+v, %v", set, err)
		}
		if !strings.Contains(h.stderr.String(), "warning: "+r.base()+"/v0.6.12 has no checksums.txt.sig") {
			t.Fatalf("stderr = %s", h.stderr.String())
		}
	})

	t.Run("a broken mirror is not a missing signature", func(t *testing.T) {
		setFail := func(m map[string]bool) {
			r.mu.Lock()
			r.fail = m
			r.mu.Unlock()
		}
		setFail(map[string]bool{"v0.6.13/" + checksumsSigName: true})
		defer setFail(nil)
		if _, err := f.loadReleaseSource(ctx, "v0.6.13", nil); err == nil || !strings.Contains(err.Error(), "500") {
			t.Fatalf("load = %v", err)
		}
		h, _, dir := pullHarness(t)
		h.env["AEROLVM_RELEASE_URL"] = r.base()
		if code := h.run("release", "pull", "v0.6.13", "-o", filepath.Join(dir, "x.tgz")); code == exitOK {
			t.Fatal("a bundle was written without the signature the release publishes")
		}
	})

	t.Run("a folder", func(t *testing.T) {
		dir, all := distDir(t, "v0.6.13", true)
		set, err := loadDirSource(dir, "v0.6.13", nil)
		if err != nil || set.signed[checksumsName] != sha(checksumsFor(all)) || set.paths[checksumsSigName] != filepath.Join(dir, checksumsSigName) {
			t.Fatalf("set = %+v, %v", set, err)
		}
		if up := set.uploads(); len(up) != len(set.files)+2 {
			t.Fatalf("uploads = %v", up)
		}
		if err := os.Remove(filepath.Join(dir, checksumsSigName)); err != nil {
			t.Fatal(err)
		}
		if set, err = loadDirSource(dir, "v0.6.13", nil); err != nil || set.signed != nil || len(set.uploads()) != len(set.files) {
			t.Fatalf("unsigned set = %+v, %v", set, err)
		}
		// A signature folder entry that is not a plain file is no signature.
		if err := os.Mkdir(filepath.Join(dir, checksumsSigName), 0o755); err != nil {
			t.Fatal(err)
		}
		if set, err = loadDirSource(dir, "v0.6.13", nil); err != nil || set.signed != nil {
			t.Fatalf("a folder named like the signature = %+v, %v", set, err)
		}
	})

	t.Run("a checksums.txt too large to be one", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, checksumsSigName), []byte("sig\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, checksumsName), make([]byte, maxMetaBytes+1), 0o644); err != nil {
			t.Fatal(err)
		}
		s := &releaseSet{paths: map[string]string{}}
		if err := s.addSigned(dir); err == nil || !strings.Contains(err.Error(), "larger than") {
			t.Fatalf("addSigned = %v", err)
		}
		if err := os.Remove(filepath.Join(dir, checksumsName)); err != nil {
			t.Fatal(err)
		}
		if err := s.addSigned(dir); err == nil {
			t.Fatal("a signature with no checksums.txt was taken")
		}
	})

	t.Run("a bundle of a release without a signature", func(t *testing.T) {
		h, r2, dir := pullHarness(t)
		r2.mu.Lock()
		delete(r2.files["v0.6.13"], checksumsSigName)
		r2.mu.Unlock()
		out := filepath.Join(dir, "x.tgz")
		if code := h.run("release", "pull", "v0.6.13", "-o", out); code != exitOK {
			t.Fatalf("pull = %d %s", code, h.stderr.String())
		}
		if !strings.Contains(h.stderr.String(), "warning: v0.6.13 publishes no checksums.txt.sig") {
			t.Fatalf("stderr = %s", h.stderr.String())
		}
		set, err := loadBundleSource(out, "v0.6.13", nil)
		if err != nil || set.signed != nil {
			t.Fatalf("set = %+v, %v", set, err)
		}
		set.cleanup()
	})
}
