package upgradewire

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSHA256Re(t *testing.T) {
	good := strings.Repeat("ab", 32)
	cases := []struct {
		in   string
		want bool
	}{
		{good, true},
		{strings.ToUpper(good), false},
		{good[:63], false},
		{good + "a", false},
		{"../" + good[3:], false},
		{"", false},
	}
	for _, c := range cases {
		if got := SHA256Re.MatchString(c.in); got != c.want {
			t.Errorf("SHA256Re(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

// The JSON names are the wire contract between sandboxd and aerolvm; a
// rename here breaks an older CLI against a newer server.
func TestWireNames(t *testing.T) {
	b, err := json.Marshal(ApplyRequest{Version: "v1", Files: map[string]string{"a": "b"}, Source: SourceUpload, Hold: true, Batch: "10%", PauseAfter: 2, NodeTimeout: "10m", AllowDowntime: true, AllowUnversioned: true})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"version":"v1","files":{"a":"b"},"source":"upload","hold":true,"batch":"10%","pause_after":2,"node_timeout":"10m","allow_downtime":true,"allow_unversioned":true}`
	if string(b) != want {
		t.Fatalf("ApplyRequest JSON\n got %s\nwant %s", b, want)
	}
	var r Rollout
	if err := json.Unmarshal([]byte(`{"id":"r1","state":"paused","direction":"upgrade","target_version":"v2","nodes":[{"node_id":"w1","state":"manual","manual_command":"sudo sandboxd upgrade node v2"}]}`), &r); err != nil {
		t.Fatal(err)
	}
	if r.State != StatePaused || r.Direction != DirectionUpgrade || len(r.Nodes) != 1 || r.Nodes[0].State != NodeManual || r.Nodes[0].ManualCommand == "" {
		t.Fatalf("Rollout decode: %+v", r)
	}
	if err := json.Unmarshal([]byte(`{"id":"r2","active_version":"v0.6.12","active_fsm_ops_version":13,"nodes":[{"node_id":"s1","migrated":true}]}`), &r); err != nil {
		t.Fatal(err)
	}
	if r.ActiveVersion != "v0.6.12" || r.ActiveFSMOpsVersion != 13 || !r.Nodes[0].Migrated {
		t.Fatalf("Rollout active version decode: %+v", r)
	}
	b, err = json.Marshal(NodeUpgradeResponse{Op: "o1", State: "done", Version: "v1", From: "v2", Rollback: true})
	if err != nil {
		t.Fatal(err)
	}
	want = `{"op":"o1","state":"done","version":"v1","from":"v2","rollback":true,"started_at":"0001-01-01T00:00:00Z","updated_at":"0001-01-01T00:00:00Z"}`
	if string(b) != want {
		t.Fatalf("NodeUpgradeResponse JSON\n got %s\nwant %s", b, want)
	}
}

func TestFirecrackerFileNames(t *testing.T) {
	cases := []struct {
		name, arch string
		ok         bool
	}{
		{"firecracker_linux_amd64", "amd64", true},
		{"jailer_linux_arm64", "arm64", true},
		{"firecracker-kernel_linux_amd64", "amd64", true},
		{"firecracker-kernel_linux_amd64.config", "amd64", true},
		{"firecracker_linux_amd64.config", "", false}, // only the kernel has a config
		{"jailer_linux_amd64.config", "", false},
		{"firecracker", "", false}, // a CPU type is part of the name
		{"firecracker_darwin_arm64", "", false},
		{"v0.7.8_firecracker_linux_amd64", "", false}, // the tagged copy is not the asset
		{"sandboxd_linux_amd64", "", false},
	}
	for _, c := range cases {
		arch, ok := FirecrackerFileArch(c.name)
		if arch != c.arch || ok != c.ok {
			t.Errorf("FirecrackerFileArch(%q) = %q, %v; want %q, %v", c.name, arch, ok, c.arch, c.ok)
		}
	}
	for name, want := range map[string]string{
		"firecracker_linux_amd64":               "jailer_linux_amd64",
		"jailer_linux_amd64":                    "firecracker_linux_amd64",
		"firecracker-kernel_linux_arm64":        "firecracker-kernel_linux_arm64.config",
		"firecracker-kernel_linux_arm64.config": "firecracker-kernel_linux_arm64",
		"caddy_linux_amd64":                     "",
	} {
		if got := firecrackerPartner(name); got != want {
			t.Errorf("firecrackerPartner(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestCheckFirecrackerFiles(t *testing.T) {
	h := strings.Repeat("a", 64)
	full := func() map[string]string {
		return map[string]string{
			"firecracker_linux_amd64": h, "jailer_linux_amd64": h,
			"firecracker-kernel_linux_amd64": h, "firecracker-kernel_linux_amd64.config": h,
		}
	}
	cases := []struct {
		name string
		edit func(m map[string]string)
		want string
	}{
		{"all four", func(map[string]string) {}, ""},
		{"none", func(m map[string]string) { clear(m) }, ""},
		{"one pair only", func(m map[string]string) {
			delete(m, "firecracker-kernel_linux_amd64")
			delete(m, "firecracker-kernel_linux_amd64.config")
		}, ""},
		{"firecracker without jailer", func(m map[string]string) { delete(m, "jailer_linux_amd64") }, "names firecracker_linux_amd64 but not jailer_linux_amd64"},
		{"kernel without config", func(m map[string]string) { delete(m, "firecracker-kernel_linux_amd64.config") }, "but not firecracker-kernel_linux_amd64.config"},
		{"pair split across CPU types", func(m map[string]string) {
			delete(m, "jailer_linux_amd64")
			m["jailer_linux_arm64"] = h
		}, "the two go together"},
		{"another file", func(m map[string]string) { m["sandboxd_linux_amd64"] = h }, `"sandboxd_linux_amd64" is not a Firecracker file`},
		{"bad hash", func(m map[string]string) { m["jailer_linux_amd64"] = "XYZ" }, "is not 64 lower-case hex digits"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := full()
			c.edit(m)
			err := CheckFirecrackerFiles(m)
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Fatalf("CheckFirecrackerFiles = %v, want %q", err, c.want)
			}
		})
	}
}

// A rollout's scope: three values, sent only when set, so a whole-cluster
// apply is the same bytes as before scopes. An older leader decodes a
// scoped apply as one for every node, and an older operator decodes a
// scoped rollout as before; both are the "one full wave first" and
// old-operator cases the cluster and the operator handle.
func TestScopeWire(t *testing.T) {
	for _, scope := range []string{ScopeAll, ScopeServers, ScopeDataPlane} {
		if err := CheckScope(scope); err != nil {
			t.Errorf("CheckScope(%q) = %v", scope, err)
		}
	}
	for _, scope := range []string{"workers", "Servers", " servers", "all"} {
		if err := CheckScope(scope); err == nil {
			t.Errorf("CheckScope(%q) passed", scope)
		}
	}
	b, err := json.Marshal(ApplyRequest{Version: "v1", Source: SourceImages})
	if err != nil || strings.Contains(string(b), "scope") {
		t.Fatalf("a whole-cluster apply sends a scope: %s %v", b, err)
	}
	if strings.Contains(string(b), "upgrade_from_min") {
		t.Fatalf("an apply without a floor sends one: %s", b)
	}
	b, err = json.Marshal(ApplyRequest{Version: "v1", Source: SourceImages, Scope: ScopeServers, UpgradeFromMin: "v0.7.8"})
	if err != nil || !strings.Contains(string(b), `"scope":"servers"`) || !strings.Contains(string(b), `"upgrade_from_min":"v0.7.8"`) {
		t.Fatalf("wire name: %s %v", b, err)
	}
	var oldApply struct {
		Version string `json:"version"`
		Source  string `json:"source"`
	}
	if err := json.Unmarshal(b, &oldApply); err != nil || oldApply.Version != "v1" {
		t.Fatalf("an older leader reads %+v, %v", oldApply, err)
	}
	raw := `{"id":"r1","state":"running","target_version":"v0.8.0","scope":"servers","nodes":[{"node_id":"s1","state":"upgrading","operator":true}]}`
	var r Rollout
	if err := json.Unmarshal([]byte(raw), &r); err != nil || r.Scope != ScopeServers {
		t.Fatalf("Rollout scope decode: %+v %v", r, err)
	}
	var oldRollout struct {
		ID            string        `json:"id"`
		State         string        `json:"state"`
		TargetVersion string        `json:"target_version"`
		Nodes         []RolloutNode `json:"nodes"`
	}
	if err := json.Unmarshal([]byte(raw), &oldRollout); err != nil || oldRollout.TargetVersion != "v0.8.0" || len(oldRollout.Nodes) != 1 {
		t.Fatalf("an older operator reads %+v, %v", oldRollout, err)
	}
}

// An older leader or node decodes the request into a type without the new
// field. It must still decode, and see only today's files.
func TestFirecrackerFilesAreIgnoredByAnOlderDecoder(t *testing.T) {
	h := strings.Repeat("a", 64)
	b, err := json.Marshal(ApplyRequest{Version: "v1", Source: SourceRelease, Files: map[string]string{"sandboxd_linux_amd64": h},
		FirecrackerFiles: map[string]string{"firecracker_linux_amd64": h, "jailer_linux_amd64": h}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"firecracker_files":{"firecracker_linux_amd64"`) {
		t.Fatalf("wire name: %s", b)
	}
	var old struct {
		Version string            `json:"version"`
		Files   map[string]string `json:"files"`
		Source  string            `json:"source"`
	}
	if err := json.Unmarshal(b, &old); err != nil {
		t.Fatal(err)
	}
	if len(old.Files) != 1 || old.Files["sandboxd_linux_amd64"] != h {
		t.Fatalf("an older leader sees %v", old.Files)
	}
	b, err = json.Marshal(NodeUpgradeRequest{Version: "v1", Files: map[string]string{"sandboxd_linux_amd64": h}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "firecracker_files") {
		t.Fatalf("an empty field is sent: %s", b)
	}
}

func TestCheckSignedChecksums(t *testing.T) {
	h := strings.Repeat("a", 64)
	cases := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"both", map[string]string{"checksums.txt": h, "checksums.txt.sig": h}, ""},
		{"none", nil, ""},
		{"no signature", map[string]string{"checksums.txt": h}, "the two go together"},
		{"signature only", map[string]string{"checksums.txt.sig": h}, "the two go together"},
		{"another file", map[string]string{"checksums.txt": h, "checksums.txt.sig": h, "sandboxd_linux_amd64": h}, `"sandboxd_linux_amd64" is not checksums.txt`},
		{"bad hash", map[string]string{"checksums.txt": "nope", "checksums.txt.sig": h}, `signed_checksums[checksums.txt]: "nope"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := CheckSignedChecksums(c.files)
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Fatalf("CheckSignedChecksums = %v, want %q", err, c.want)
			}
		})
	}
	for name, want := range map[string]bool{"checksums.txt": true, "checksums.txt.sig": true, "release.json": false, "v1_checksums.txt": false} {
		if IsSignedChecksumsFile(name) != want {
			t.Errorf("IsSignedChecksumsFile(%q) = %v", name, !want)
		}
	}
}

// signed_checksums is a field of its own, as firecracker_files is: an
// older leader or node decodes the request and sees only the files.
func TestSignedChecksumsAreIgnoredByAnOlderDecoder(t *testing.T) {
	h := strings.Repeat("a", 64)
	b, err := json.Marshal(NodeUpgradeRequest{Version: "v1", Files: map[string]string{"sandboxd_linux_amd64": h},
		SignedChecksums: map[string]string{"checksums.txt": h, "checksums.txt.sig": h}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"signed_checksums":{"checksums.txt"`) {
		t.Fatalf("wire name: %s", b)
	}
	var old struct {
		Files map[string]string `json:"files"`
	}
	if err := json.Unmarshal(b, &old); err != nil || len(old.Files) != 1 {
		t.Fatalf("an older node sees %v (%v)", old.Files, err)
	}
	if b, _ = json.Marshal(ApplyRequest{Version: "v1"}); strings.Contains(string(b), "signed_checksums") {
		t.Fatalf("an empty field is sent: %s", b)
	}
}
