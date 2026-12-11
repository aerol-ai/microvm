package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/release"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// The KVM backend's files in `aerolvm upgrade` and `aerolvm release pull`:
// carried only when the target's release.json says the release ships
// them, and always in the request's own FirecrackerFiles field, which a
// leader or node on an older release ignores.

// fcReleaseFiles is a release that ships the Firecracker files for arches.
func fcReleaseFiles(version string, arches ...string) map[string][]byte {
	meta := releaseMeta(version, "v0.6.12", "install-"+version, []int{1, 2})
	meta.FirecrackerFiles = true
	files := releaseFiles(version, meta, arches...)
	for _, a := range arches {
		for _, n := range []string{"firecracker", "jailer", "firecracker-kernel", "firecracker-kernel_linux_" + a + ".config"} {
			if !strings.HasSuffix(n, ".config") {
				n += "_linux_" + a
			}
			files[n] = []byte(n + " " + version + "\n")
			files[version+"_"+n] = files[n]
		}
	}
	return files
}

func fcNames(set map[string]string) []string {
	var out []string
	for n := range set {
		if _, ok := upgradewire.FirecrackerFileArch(n); ok {
			out = append(out, n)
		}
	}
	return out
}

func TestPickFirecrackerFiles(t *testing.T) {
	h := func(c string) string { return strings.Repeat(c, 64) }
	names := map[string]string{
		"sandboxd_linux_amd64": h("1"), "toolboxd_linux_amd64": h("2"),
		"firecracker_linux_amd64": h("3"), "jailer_linux_amd64": h("4"),
		"firecracker-kernel_linux_amd64": h("5"), "firecracker-kernel_linux_amd64.config": h("6"),
		"firecracker_linux_arm64": h("7"), "jailer_linux_arm64": h("8"),
		"v0.7.9_firecracker_linux_amd64": h("3"),
	}
	base := func() map[string]string {
		return map[string]string{"sandboxd_linux_amd64": h("1"), "toolboxd_linux_amd64": h("2")}
	}
	ships := &release.Metadata{FirecrackerFiles: true}
	for _, tc := range []struct {
		name  string
		names map[string]string
		meta  *release.Metadata
		want  int
		err   string
	}{
		{"no release.json", names, nil, 0, ""},
		{"a release.json without the line", names, &release.Metadata{}, 0, ""},
		{"the line: the sandboxd CPU types' files, not the tagged copies", names, ships, 4, ""},
		{"the line but no files", map[string]string{"sandboxd_linux_amd64": h("1")}, ships, 0, "says the release ships the Firecracker files, but there are none for amd64"},
		{"the line but half a pair", map[string]string{"firecracker_linux_amd64": h("3")}, ships, 0, "the two go together"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := base()
			err := pickFirecrackerFiles(files, tc.names, tc.meta)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil || len(fcNames(files)) != tc.want || len(files) != 2+tc.want {
				t.Fatalf("files = %v, %v", files, err)
			}
		})
	}
	set := &releaseSet{files: map[string]string{"sandboxd_linux_amd64": h("1"), "jailer_linux_amd64": h("4"), release.FileName: h("9")}}
	files, fc := set.split()
	if len(files) != 2 || len(fc) != 1 || fc["jailer_linux_amd64"] == "" {
		t.Fatalf("split = %v / %v", files, fc)
	}
	if _, fc := (&releaseSet{files: base()}).split(); fc != nil {
		t.Fatalf("a set without them split out %v", fc)
	}
}

// A release with the line: single node and cluster alike get the files in
// FirecrackerFiles, never in Files. A release without it sends exactly
// what it sent before.
func TestUpgradeApplyCarriesFirecrackerFiles(t *testing.T) {
	r := newFakeReleases(t)
	publishStd(r)
	r.publish("v0.6.14", fcReleaseFiles("v0.6.14", "amd64", "arm64"), true)

	f := newFakeUpgrade(t, false, "v0.6.12")
	h := upgradeHarness(t, f)
	h.env["AEROLVM_RELEASE_URL"] = r.base()
	if code := h.run("upgrade", "apply", "v0.6.14"); code != exitOK {
		t.Fatal(h.stderr.String())
	}
	req := f.nodeReqs[0]
	if len(fcNames(req.Files)) != 0 || len(req.Files) != 7 || len(req.FirecrackerFiles) != 8 ||
		req.FirecrackerFiles["firecracker-kernel_linux_arm64.config"] != sha(r.files["v0.6.14"]["firecracker-kernel_linux_arm64.config"]) {
		t.Fatalf("single-node request = %+v", req)
	}

	fc := newFakeUpgrade(t, true, "v0.6.12")
	stdFleet(fc, "v0.6.12")
	hc := upgradeHarness(t, fc)
	hc.env["AEROLVM_RELEASE_URL"] = r.base()
	if code := hc.run("upgrade", "apply", "v0.6.14", "--arch", "amd64", "--allow-downtime"); code != exitOK {
		t.Fatal(hc.stderr.String())
	}
	areq := fc.applyReqs[0]
	if len(fcNames(areq.Files)) != 0 || len(areq.FirecrackerFiles) != 4 || areq.FirecrackerFiles["jailer_linux_arm64"] != "" {
		t.Fatalf("cluster request = %+v", areq)
	}

	// v0.6.13's release.json has no line: no field at all.
	fo := newFakeUpgrade(t, true, "v0.6.12")
	stdFleet(fo, "v0.6.12")
	ho := upgradeHarness(t, fo)
	ho.env["AEROLVM_RELEASE_URL"] = r.base()
	if code := ho.run("upgrade", "apply", "v0.6.13", "--allow-downtime"); code != exitOK {
		t.Fatal(ho.stderr.String())
	}
	if last := fo.applyReqs[0]; last.FirecrackerFiles != nil || len(last.Files) != 7 {
		t.Fatalf("a release without them sent %+v", last)
	}
}

// --from checks the Firecracker files against checksums.txt like the
// others, and refuses a directory that lacks them when release.json says
// the release ships them.
func TestLoadDirSourceFirecrackerFiles(t *testing.T) {
	all := fcReleaseFiles("v0.6.14", "amd64", "arm64")
	write := func(dir string, names ...string) {
		for _, n := range names {
			if err := os.WriteFile(filepath.Join(dir, n), all[n], 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, checksumsName), checksumsFor(all), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	base := []string{"sandboxd_linux_amd64", "toolboxd_linux_amd64", release.FileName}
	fc := []string{"firecracker_linux_amd64", "jailer_linux_amd64", "firecracker-kernel_linux_amd64", "firecracker-kernel_linux_amd64.config"}
	dir := t.TempDir()
	write(dir, append(base, fc...)...)
	set, err := loadDirSource(dir, "v0.6.14", nil)
	if err != nil || len(set.files) != 7 || set.paths["firecracker-kernel_linux_amd64.config"] == "" {
		t.Fatalf("set = %+v %v", set, err)
	}
	none := t.TempDir()
	write(none, base...)
	if _, err := loadDirSource(none, "v0.6.14", nil); err == nil || !strings.Contains(err.Error(), "there are none for amd64") {
		t.Fatalf("no Firecracker files = %v", err)
	}
	evil := t.TempDir()
	write(evil, append(base, fc...)...)
	if err := os.WriteFile(filepath.Join(evil, "jailer_linux_amd64"), []byte("evil"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadDirSource(evil, "v0.6.14", nil); err == nil || !strings.Contains(err.Error(), "jailer_linux_amd64 has SHA-256") {
		t.Fatalf("a changed jailer = %v", err)
	}
}

// release pull takes the Firecracker files when release.json says so, and
// the bundle reads back with them.
func TestReleasePullFirecrackerFiles(t *testing.T) {
	h, r, dir := pullHarness(t)
	r.publish("v0.6.14", fcReleaseFiles("v0.6.14", "amd64", "arm64"), true)
	out := filepath.Join(dir, "fc.tgz")
	if code := h.run("release", "pull", "v0.6.14", "-o", out, "--arch", "arm64"); code != exitOK {
		t.Fatalf("pull = %d %s", code, h.stderr.String())
	}
	set, err := loadBundleSource(out, "v0.6.14", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer set.cleanup()
	if got := fcNames(set.files); len(got) != 4 || set.files["firecracker_linux_amd64"] != "" {
		t.Fatalf("bundle files = %v", set.files)
	}
	// A Firecracker file the mirror fails to serve fails the pull.
	r.fail = map[string]bool{"v0.6.14/jailer_linux_arm64": true}
	if code := h.run("release", "pull", "v0.6.14", "-o", filepath.Join(dir, "fail.tgz"), "--arch", "arm64"); code != exitError ||
		!strings.Contains(h.stderr.String(), "jailer_linux_arm64") {
		t.Fatalf("pull with a broken mirror = %d %s", code, h.stderr.String())
	}
	r.fail = nil
	// A release whose release.json has the line but whose files are gone.
	broken := fcReleaseFiles("v0.6.15", "amd64")
	for n := range broken {
		if strings.Contains(n, "jailer") {
			delete(broken, n)
		}
	}
	r.publish("v0.6.15", broken, false)
	if code := h.run("release", "pull", "v0.6.15", "-o", filepath.Join(dir, "broken.tgz")); code != exitError ||
		!strings.Contains(h.stderr.String(), "the two go together") {
		t.Fatalf("pull of a broken release = %d %s", code, h.stderr.String())
	}
}

// plan says the files go, and which nodes pass them over this time: the
// ones whose installed release is older than them.
func TestUpgradePlanFirecrackerFiles(t *testing.T) {
	h, f, r := planHarness(t, true, "v0.6.12")
	r.publish("v0.6.14", fcReleaseFiles("v0.6.14", "amd64", "arm64"), true)
	r.publish("v0.6.15", fcReleaseFiles("v0.6.15", "amd64", "arm64"), true)
	stdFleet(f, "v0.6.12")
	f.members[6]["version"] = "v0.6.14"
	var p upgradePlan
	if code := h.run("upgrade", "plan", "v0.6.15", "--json"); code != exitOK {
		t.Fatal(h.stderr.String())
	}
	h.jsonOut(&p)
	want := "firecracker, jailer and the guest kernel go too; a node installs them only if it runs Firecracker on KVM; nodes on v0.6.12 pass them over this time and get them at their next upgrade"
	if !slices.Contains(p.Warnings, want) {
		t.Fatalf("warnings = %q", p.Warnings)
	}
	stdFleet(f, "v0.6.14")
	if code := h.run("upgrade", "plan", "v0.6.15", "--json"); code != exitOK {
		t.Fatal(h.stderr.String())
	}
	h.jsonOut(&p)
	if !slices.Contains(p.Warnings, "firecracker, jailer and the guest kernel go too; a node installs them only if it runs Firecracker on KVM") {
		t.Fatalf("warnings = %q", p.Warnings)
	}
	// A target without them says nothing.
	stdFleet(f, "v0.6.12")
	if code := h.run("upgrade", "plan", "v0.6.13", "--json"); code != exitOK {
		t.Fatal(h.stderr.String())
	}
	h.jsonOut(&p)
	for _, w := range p.Warnings {
		if strings.Contains(w, "jailer") {
			t.Fatalf("warnings = %q", p.Warnings)
		}
	}
}
