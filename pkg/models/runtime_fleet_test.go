package models

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestSetFree: free room lands on the runtime it belongs to, pools sorted
// with the unlabeled one first; a runtime with none, and a name with no
// row, get nothing; the caller's slice is not reordered in place.
func TestSetFree(t *testing.T) {
	var nilResp *ListRuntimesResponse
	nilResp.SetFree(map[string][]RuntimeFree{RuntimeDocker: {{Nodes: 1}}}) // must not panic

	in := []RuntimeFree{{Pool: "z", Nodes: 1}, {Nodes: 2}, {Pool: "a", Nodes: 3}}
	resp := ListRuntimes(map[string]int{RuntimeDocker: 6, RuntimeGvisor: 1}, true)
	resp.SetFree(map[string][]RuntimeFree{RuntimeDocker: in, "runc": {{Nodes: 9}}})
	for _, e := range resp.Runtimes {
		switch e.Name {
		case RuntimeDocker:
			var pools []string
			for _, f := range e.Free {
				pools = append(pools, f.Pool)
			}
			if strings.Join(pools, ",") != ",a,z" {
				t.Fatalf("docker pools = %q, want the unlabeled pool, then a, then z", pools)
			}
		default:
			if e.Free != nil {
				t.Fatalf("%s got free room it was not given: %+v", e.Name, e.Free)
			}
		}
	}
	if in[0].Pool != "z" {
		t.Fatal("SetFree sorted the caller's slice in place")
	}
}

// TestMarkPodMode: a pod-only runtime loses snapshots, pause and moves and
// keeps its warm pool and the rest; other runtimes are untouched.
func TestMarkPodMode(t *testing.T) {
	var nilResp *ListRuntimesResponse
	nilResp.MarkPodMode(map[string]bool{RuntimeDocker: true}) // must not panic

	for _, tc := range []struct {
		name    string
		podOnly map[string]bool
		cleared []string
	}{
		{name: "none", podOnly: nil},
		{name: "docker and gvisor", podOnly: map[string]bool{RuntimeDocker: true, RuntimeGvisor: true}, cleared: []string{RuntimeDocker, RuntimeGvisor}},
		{name: "a runtime that has nothing to clear", podOnly: map[string]bool{RuntimeIsolate: true}, cleared: []string{RuntimeIsolate}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := ListRuntimes(map[string]int{RuntimeDocker: 1, RuntimeGvisor: 1}, false)
			resp.MarkPodMode(tc.podOnly)
			for i, e := range resp.Runtimes {
				row := runtimeTable[i].Features
				want := row
				for _, name := range tc.cleared {
					if name == e.Name {
						want.Snapshots, want.Pause, want.Moves = false, false, MovesNone
					}
				}
				if e.Features != want {
					t.Errorf("%s features = %+v, want %+v", e.Name, e.Features, want)
				}
			}
		})
	}
}

// TestRuntimeFreeJSON: the wire shape, with the Nitro figures present only
// when some node reported them, 0 included (a full pool is not "unknown").
func TestRuntimeFreeJSON(t *testing.T) {
	var f RuntimeFree
	f.Pool, f.Nodes, f.CPU, f.MemoryMB = "nitro", 2, 3.5, 4096
	if body, _ := json.Marshal(f); string(body) != `{"pool":"nitro","nodes":2,"cpu":3.5,"memory_mb":4096}` {
		t.Fatalf("no Nitro figures = %s", body)
	}
	f.AddNitroVCPUs(0)
	f.AddNitroVCPUs(-3) // never below zero
	f.AddNitroMemoryMB(512)
	f.AddNitroMemoryMB(256)
	if body, _ := json.Marshal(f); string(body) != `{"pool":"nitro","nodes":2,"cpu":3.5,"memory_mb":4096,"nitro_vcpus":0,"nitro_memory_mb":768}` {
		t.Fatalf("with Nitro figures = %s", body)
	}
	unlabeled, _ := json.Marshal(RuntimeFree{Nodes: 1})
	if strings.Contains(string(unlabeled), `"pool"`) {
		t.Fatalf("an unlabeled entry names a pool: %s", unlabeled)
	}
}
