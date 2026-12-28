package config

import (
	"strings"
	"testing"
)

// TestWasmWorkerAgainstJailer: the WASM workers share no uid and no gid
// with the Firecracker jailer as set (#2364). The helper shares each VM's
// files 0640 with the jailer's gid, so a worker in that group could read
// them. pkg/daemon checks single mode's pick of sandboxd-jailer.
func TestWasmWorkerAgainstJailer(t *testing.T) {
	both := map[string]string{
		"SB_PAT_TOKEN":          "operator-pat",
		"SB_ENABLE_WASM":        "true",
		"SB_ENABLE_FIRECRACKER": "true",
	}
	for _, tc := range []struct {
		name    string
		env     map[string]string
		want    string // "" loads
		wantGID int
	}{
		{name: "the defaults share nothing", env: both, wantGID: DefaultWasmWorkerID},
		{name: "the workers' gid moved onto the jailer's", env: mergeEnv(both, map[string]string{"SB_WASM_WORKER_GID": "61002"}),
			want: "SB_WASM_WORKER_GID=61002 is the Firecracker jailer's gid (SB_JAILER_UID/SB_JAILER_GID): an escape from a WASM sandbox or from them could reach what the other shares with its group, such as every VM's files; " +
				"leave SB_WASM_WORKER_GID unset for its default 61000, or set SB_JAILER_GID to another id"},
		{name: "the jailer's gid moved onto the workers' default", env: mergeEnv(both, map[string]string{"SB_JAILER_GID": "61000"}),
			want: "SB_WASM_WORKER_GID is at its default 61000, so set SB_JAILER_GID to another id"},
		{name: "both moved onto one gid", env: mergeEnv(both, map[string]string{"SB_WASM_WORKER_GID": "62000", "SB_JAILER_GID": "62000"}),
			want: "SB_WASM_WORKER_GID=62000 is the Firecracker jailer's gid"},
		{name: "the workers' uid moved onto the jailer's", env: mergeEnv(both, map[string]string{"SB_WASM_WORKER_UID": "61002"}),
			want: "SB_WASM_WORKER_UID=61002 is the Firecracker jailer's uid (SB_JAILER_UID/SB_JAILER_GID): an escape from a WASM sandbox or from them could signal the other's processes and read their files; " +
				"leave SB_WASM_WORKER_UID unset for its default 61000, or set SB_JAILER_UID to another id"},
		{name: "the jailer's uid moved onto the workers' default", env: mergeEnv(both, map[string]string{"SB_JAILER_UID": "61000"}),
			want: "SB_WASM_WORKER_UID is at its default 61000, so set SB_JAILER_UID to another id"},
		// Each side's uid may be the other's gid: no file or process is
		// shared that way.
		{name: "the workers' gid is the jailer's uid", env: mergeEnv(both, map[string]string{"SB_WASM_WORKER_GID": "62000", "SB_JAILER_UID": "62000"}), wantGID: 62000},
		// No jailer, no jailer's group: VMs then run as sandboxd.
		{name: "the jailer's gid, jailer off", env: mergeEnv(both, map[string]string{"SB_FIRECRACKER_USE_JAILER": "false", "SB_WASM_WORKER_GID": "61002"}), wantGID: 61002},
		{name: "the jailer's gid, Firecracker off", env: mergeEnv(both, map[string]string{"SB_ENABLE_FIRECRACKER": "false", "SB_WASM_WORKER_GID": "61002"}), wantGID: 61002},
		// Workers that do not drop run as sandboxd, not as these ids.
		{name: "the jailer's gid, workers do not drop", env: mergeEnv(both, map[string]string{"SB_WASM_WORKER_DROP_PRIVS": "false", "SB_WASM_WORKER_GID": "61002"}), wantGID: 61002},
		{name: "the jailer's gid, WASM off", env: mergeEnv(both, map[string]string{"SB_ENABLE_WASM": "false", "SB_WASM_WORKER_GID": "61002"}), wantGID: 61002},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			cfg, err := Load()
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("Load() error = %v, want %q", err, tc.want)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			if cfg.WasmWorkerGID != tc.wantGID {
				t.Fatalf("WASM worker gid %d, want %d", cfg.WasmWorkerGID, tc.wantGID)
			}
		})
	}
}

// TestCheckWasmWorkerPeers: the first peer with the workers' uid or gid is
// named, uid first; 0 is no id.
func TestCheckWasmWorkerPeers(t *testing.T) {
	jailer := IsolateJailPeer{Who: "the Firecracker jailer's", Source: "j", MoveUID: "move j's uid", MoveGID: "move j's gid", UID: 990, GID: 991}
	onDefault := IsolateJailPeer{Who: "p's", Source: "p", MoveUID: "move p's uid", MoveGID: "move p's gid", UID: 62000, GID: DefaultWasmWorkerID}
	for _, tc := range []struct {
		name     string
		uid, gid int
		peers    []IsolateJailPeer
		want     string // "" passes
	}{
		{"no peers", 61000, 61000, nil, ""},
		{"none shared", 61000, 61000, []IsolateJailPeer{jailer}, ""},
		{"a peer with no ids", 61000, 61000, []IsolateJailPeer{{Who: "x", Source: "y"}}, ""},
		{"the uid is named before the gid", 990, 991, []IsolateJailPeer{jailer}, "SB_WASM_WORKER_UID=990 is the Firecracker jailer's uid (j)"},
		{"the second peer's gid", 61000, 61000, []IsolateJailPeer{jailer, onDefault}, "SB_WASM_WORKER_GID=61000 is p's gid (p)"},
		// The step: the workers back to their default, or, already there,
		// the peer.
		{"the workers moved onto a peer's uid", 990, 61000, []IsolateJailPeer{jailer}, "files; leave SB_WASM_WORKER_UID unset for its default 61000, or move j's uid"},
		{"the workers moved onto a peer's gid", 61000, 991, []IsolateJailPeer{jailer}, "files; leave SB_WASM_WORKER_GID unset for its default 61000, or move j's gid"},
		{"a peer moved onto the workers' default", 61000, 61000, []IsolateJailPeer{onDefault}, "files; SB_WASM_WORKER_GID is at its default 61000, so move p's gid"},
	} {
		err := CheckWasmWorkerPeers(tc.uid, tc.gid, tc.peers...)
		if tc.want == "" {
			if err != nil {
				t.Errorf("%s: %v", tc.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
}
