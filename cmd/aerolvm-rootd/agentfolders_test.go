package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/rootd"
)

// TestAgentFoldersCode: the one-shot sandboxd.service runs as root before
// sandboxd starts (M1 PR 10). The walk itself is internal/rootd's; here
// are the command line, the folders it names and its exit codes.
func TestAgentFoldersCode(t *testing.T) {
	var got rootd.AgentFolders
	giveToAgent = func(f rootd.AgentFolders) (rootd.AgentFolderResult, error) {
		got = f
		return rootd.AgentFolderResult{Changed: 3, Walked: 9}, nil
	}
	// No host's WASM workers or V8 groups are looked at here
	// (TestAgentFoldersStopsSingleWasmWorkers, TestAgentFoldersStopsSingleV8Groups).
	noSingleV8(t)
	stopSingleWorkers = func(rootd.SingleWasmWorkers) rootd.SingleWorkersResult { return rootd.SingleWorkersResult{} }
	t.Cleanup(func() { giveToAgent, stopSingleWorkers = rootd.GiveToAgent, rootd.StopSingleWasmWorkers })
	env := map[string]string{"SB_CLUSTER_TLS_DIR": "/etc/sandboxd/tls"}
	getenv := func(k string) string { return env[k] }

	for _, tc := range []struct {
		name string
		args []string
		code int
		out  string
	}{
		{"gives the folders", []string{"--user", "65531"}, 0, "changed=3"},
		{"no user", nil, 1, "name the agent's user"},
		{"root", []string{"--user", "0"}, 1, "must not be root"},
		{"a stray argument", []string{"--user", "65531", "now"}, 2, "unexpected argument"},
		{"an unknown flag", []string{"--uid", "1"}, 2, "flag provided but not defined"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			if code := agentFoldersCode(tc.args, getenv, &out); code != tc.code {
				t.Fatalf("code %d, want %d: %s", code, tc.code, out.String())
			}
			if !strings.Contains(out.String(), tc.out) {
				t.Fatalf("output %q, want %q", out.String(), tc.out)
			}
		})
	}
	if strings.Join(got.Dirs, ",") != "/etc/sandboxd/cluster-ca,/etc/sandboxd/tls,/run/sandboxd,/var/lib/sandboxd" || got.UID != 65531 {
		t.Fatalf("walked %+v", got)
	}

	// A walk that fails fails the unit's start, and sandboxd with it.
	giveToAgent = func(rootd.AgentFolders) (rootd.AgentFolderResult, error) {
		return rootd.AgentFolderResult{Changed: 1}, errors.New("chown: read-only file system")
	}
	var out bytes.Buffer
	if code := agentFoldersCode([]string{"--user", "65531"}, getenv, &out); code != 1 || !strings.Contains(out.String(), "read-only") {
		t.Fatalf("code %d: %s", code, out.String())
	}
	// Caches single mode left: the ones removed and the ones kept are said.
	giveToAgent = func(rootd.AgentFolders) (rootd.AgentFolderResult, error) {
		return rootd.AgentFolderResult{Walked: 4, ForgottenCaches: 2, CacheErrors: []string{"/c/owners/operator: busy"}}, nil
	}
	out.Reset()
	if code := agentFoldersCode([]string{"--user", "65531"}, getenv, &out); code != 0 ||
		!strings.Contains(out.String(), "caches=2") || !strings.Contains(out.String(), "/c/owners/operator: busy") {
		t.Fatalf("code %d: %q", code, out.String())
	}
	// Spill folders single mode left (#2274): the ones given split's
	// layout and the ones left are said.
	giveToAgent = func(rootd.AgentFolders) (rootd.AgentFolderResult, error) {
		return rootd.AgentFolderResult{Walked: 6, Changed: 1, SpillFolders: 1, SpillFiles: 2, SpillLeft: 1,
			SpillErrors: []string{"/var/lib/sandboxd/audit/wasm-spill/sb-2: operation not permitted"}}, nil
	}
	out.Reset()
	if code := agentFoldersCode([]string{"--user", "65531"}, getenv, &out); code != 0 || !strings.Contains(out.String(), "folders=1 files=2 left_as_they_were=1") ||
		!strings.Contains(out.String(), "spill_root=/var/lib/sandboxd/audit/wasm-spill") || !strings.Contains(out.String(), "sb-2: operation not permitted") {
		t.Fatalf("code %d: %q", code, out.String())
	}
	// Nothing left to move: nothing said.
	giveToAgent = func(rootd.AgentFolders) (rootd.AgentFolderResult, error) {
		return rootd.AgentFolderResult{Walked: 4}, nil
	}
	out.Reset()
	if code := agentFoldersCode([]string{"--user", "65531"}, getenv, &out); code != 0 || out.Len() != 0 {
		t.Fatalf("code %d: %q", code, out.String())
	}
}

// TestAgentFoldersStopsSingleWasmWorkers (#2341): before the walk, the
// one-shot stops the WASM workers privilege mode single left running, and
// says each one; a process it leaves, or a worker it could not stop, is
// said too, and never stops sandboxd's start.
func TestAgentFoldersStopsSingleWasmWorkers(t *testing.T) {
	var order []string
	giveToAgent = func(rootd.AgentFolders) (rootd.AgentFolderResult, error) {
		order = append(order, "walk")
		return rootd.AgentFolderResult{Walked: 4}, nil
	}
	var looked rootd.SingleWasmWorkers
	result := rootd.SingleWorkersResult{
		Stopped: []rootd.SingleWorkerProc{{PID: 10, Socket: "/run/sandboxd/wasm/.sockets/sb-1.sock"}, {PID: 11, Resident: true, Socket: "/run/sandboxd/wasm/resident/b.sock"}},
		Left:    []rootd.SingleWorkerProc{{PID: 20, Exe: "/usr/bin/sleep", Why: "it does not run sandboxd"}},
		Errors:  []string{"WASM worker pid 13 (socket /s.sock) is still there 2s after SIGKILL"},
	}
	stopSingleWorkers = func(w rootd.SingleWasmWorkers) rootd.SingleWorkersResult {
		order = append(order, "stop")
		looked = w
		return result
	}
	t.Cleanup(func() { giveToAgent, stopSingleWorkers = rootd.GiveToAgent, rootd.StopSingleWasmWorkers })
	noSingleV8(t)
	env := map[string]string{"SB_HOST_PROCESS_CGROUP_PARENT": "/aerolvm.slice"}
	getenv := func(k string) string { return env[k] }

	var out bytes.Buffer
	if code := agentFoldersCode([]string{"--user", "65531"}, getenv, &out); code != 0 {
		t.Fatalf("code %d: %s", code, out.String())
	}
	if strings.Join(order, ",") != "stop,walk" || looked.Dir() != "/sys/fs/cgroup/aerolvm.slice/aerolvm-wasm" {
		t.Fatalf("order %v, group %s", order, looked.Dir())
	}
	for _, want := range []string{
		`msg="stopped a WASM worker privilege mode single started; sandboxd starts its sandboxes again in split" pid=10 resident_host=false socket=/run/sandboxd/wasm/.sockets/sb-1.sock`,
		`pid=11 resident_host=true socket=/run/sandboxd/wasm/resident/b.sock`,
		`msg="left a process in the WASM workers' cgroup that is not a WASM worker" pid=20 exe=/usr/bin/sleep reason="it does not run sandboxd" cgroup=/sys/fs/cgroup/aerolvm.slice/aerolvm-wasm`,
		`level=WARN msg="a WASM worker privilege mode single started may still run; the next start tries again" error="WASM worker pid 13`,
		`msg="looked for the WASM workers privilege mode single started" stopped=2 left=1 errors=1`,
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}

	// A node that was always split: nothing found, nothing said.
	result = rootd.SingleWorkersResult{}
	out.Reset()
	if code := agentFoldersCode([]string{"--user", "65531"}, getenv, &out); code != 0 || out.Len() != 0 {
		t.Fatalf("code %d: %q", code, out.String())
	}
	// A parent the workers' group cannot be under: said, and the walk
	// still runs.
	env["SB_HOST_PROCESS_CGROUP_PARENT"] = "relative"
	order = nil
	out.Reset()
	if code := agentFoldersCode([]string{"--user", "65531"}, getenv, &out); code != 0 ||
		!strings.Contains(out.String(), "cannot look for the WASM workers privilege mode single started") || strings.Join(order, ",") != "walk" {
		t.Fatalf("code %d, order %v: %q", code, order, out.String())
	}
}

// noSingleV8 has the one-shot find no V8 group single left.
func noSingleV8(t *testing.T) {
	t.Helper()
	stopSingleV8 = func(rootd.SingleV8Groups) rootd.SingleV8Result { return rootd.SingleV8Result{} }
	t.Cleanup(func() { stopSingleV8 = rootd.StopSingleV8Groups })
}

// TestAgentFoldersStopsSingleV8Groups (#2367): before the walk, after the
// WASM workers, the one-shot stops the V8 group hosts privilege mode
// single left running, and says each one; a process it leaves, or a group
// it could not stop, is said too, and never stops sandboxd's start.
func TestAgentFoldersStopsSingleV8Groups(t *testing.T) {
	var order []string
	giveToAgent = func(rootd.AgentFolders) (rootd.AgentFolderResult, error) {
		order = append(order, "walk")
		return rootd.AgentFolderResult{Walked: 4}, nil
	}
	stopSingleWorkers = func(rootd.SingleWasmWorkers) rootd.SingleWorkersResult {
		order = append(order, "wasm")
		return rootd.SingleWorkersResult{}
	}
	var looked rootd.SingleV8Groups
	result := rootd.SingleV8Result{
		Stopped: []rootd.SingleV8Proc{{PID: 10, Group: "t1", Cgroup: "/aerolvm.slice/aerolvm-isolate/aerolvm-isolate-t1"},
			{PID: 11, Cgroup: "/aerolvm.slice/aerolvm-isolate-hosts"}},
		Left: []rootd.SingleV8Proc{{PID: 20, Exe: "/usr/bin/sleep", Root: "/", Why: "it does not run /usr/local/bin/workerd",
			Cgroup: "/aerolvm.slice/aerolvm-isolate-hosts"}},
		Removed: []string{"/sys/fs/cgroup/aerolvm.slice/aerolvm-isolate/aerolvm-isolate-t1"},
		Errors:  []string{"V8 group workerd pid 13 (cgroup /c) is still there 2s after SIGKILL"},
	}
	stopSingleV8 = func(g rootd.SingleV8Groups) rootd.SingleV8Result {
		order = append(order, "v8")
		looked = g
		return result
	}
	t.Cleanup(func() {
		giveToAgent, stopSingleWorkers, stopSingleV8 = rootd.GiveToAgent, rootd.StopSingleWasmWorkers, rootd.StopSingleV8Groups
	})
	env := map[string]string{"SB_HOST_PROCESS_CGROUP_PARENT": "/aerolvm.slice"}
	getenv := func(k string) string { return env[k] }

	var out bytes.Buffer
	if code := agentFoldersCode([]string{"--user", "65531"}, getenv, &out); code != 0 {
		t.Fatalf("code %d: %s", code, out.String())
	}
	if strings.Join(order, ",") != "wasm,v8,walk" || looked.JailRoot != "/aerolvm.slice/aerolvm-isolate" ||
		looked.Hosts != "/aerolvm.slice/aerolvm-isolate-hosts" {
		t.Fatalf("order %v, groups %+v", order, looked)
	}
	for _, want := range []string{
		`msg="stopped a V8 group host privilege mode single started; its sandboxes start a fresh isolate in split on their next request" pid=10 group=t1 cgroup=/aerolvm.slice/aerolvm-isolate/aerolvm-isolate-t1`,
		`pid=11 group="" cgroup=/aerolvm.slice/aerolvm-isolate-hosts`,
		`msg="left a process in a V8 group's cgroup that is not the workerd privilege mode single started" pid=20 exe=/usr/bin/sleep root=/ reason="it does not run /usr/local/bin/workerd"`,
		`level=WARN msg="a V8 group host privilege mode single started may still run; the next start tries again" error="V8 group workerd pid 13`,
		`msg="looked for the V8 group hosts privilege mode single started" stopped=2 left=1 errors=1 cgroups_removed=1 jail_cgroup_root=/aerolvm.slice/aerolvm-isolate hosts_cgroup=/aerolvm.slice/aerolvm-isolate-hosts`,
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}

	// A node that was always split: nothing found, nothing said.
	result = rootd.SingleV8Result{}
	out.Reset()
	if code := agentFoldersCode([]string{"--user", "65531"}, getenv, &out); code != 0 || out.Len() != 0 {
		t.Fatalf("code %d: %q", code, out.String())
	}
	// A parent single's groups cannot be under: said, and the walk still
	// runs.
	env["SB_HOST_PROCESS_CGROUP_PARENT"] = "relative"
	order = nil
	out.Reset()
	if code := agentFoldersCode([]string{"--user", "65531"}, getenv, &out); code != 0 ||
		!strings.Contains(out.String(), "cannot look for the V8 group hosts privilege mode single started") || strings.Join(order, ",") != "walk" {
		t.Fatalf("code %d, order %v: %q", code, order, out.String())
	}
}
