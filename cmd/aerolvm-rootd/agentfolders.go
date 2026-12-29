package main

import (
	"flag"
	"fmt"
	"io"
	"log/slog"

	"github.com/aerol-ai/microvm/internal/rootd"
)

// agentFoldersCommand is the one-shot that gives the agent its folders
// (rootd.GiveToAgent). install.sh's privilege mode split unit runs it as
// root before every sandboxd start:
//
//	ExecStartPre=+/usr/local/lib/aerolvm-rootd/aerolvm-rootd agent-folders --user sandboxd
//
// The folders come from sandboxd's own settings, which that unit's
// environment holds (sandboxd.env and cluster.env); the user from the
// unit's command line. Before the walk it stops the WASM workers and the
// V8 group hosts privilege mode single left running
// (rootd.StopSingleWasmWorkers, #2341; rootd.StopSingleV8Groups, #2367).
const agentFoldersCommand = "agent-folders"

// giveToAgent is rootd.GiveToAgent, stopSingleWorkers
// rootd.StopSingleWasmWorkers and stopSingleV8 rootd.StopSingleV8Groups;
// tests replace them.
var (
	giveToAgent       = rootd.GiveToAgent
	stopSingleWorkers = rootd.StopSingleWasmWorkers
	stopSingleV8      = rootd.StopSingleV8Groups
)

// agentFoldersCode runs the one-shot and returns its exit code: 0 when every
// folder is the agent's, 1 when one could not be given, 2 for a usage
// error.
func agentFoldersCode(args []string, getenv func(string) string, stderr io.Writer) int {
	fs := flag.NewFlagSet("aerolvm-rootd agent-folders", flag.ContinueOnError)
	fs.SetOutput(stderr)
	who := fs.String("user", "", "the agent's user: a name or a uid")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "aerolvm-rootd agent-folders: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	log := slog.New(slog.NewTextHandler(stderr, nil))
	f, err := rootd.AgentFoldersFromEnv(getenv, *who)
	if err != nil {
		log.Error("cannot give the agent its folders", "error", err)
		return 1
	}
	// Before the walk: what a worker writes as it stops is then in the
	// folders the walk gives split's layout.
	stopSingleWasmWorkers(getenv, log)
	stopSingleV8Groups(getenv, log)
	res, err := giveToAgent(f)
	if err != nil {
		log.Error("cannot give the agent its folders", "error", err, "changed_so_far", res.Changed)
		return 1
	}
	if res.ForgottenCaches > 0 {
		log.Info("removed the WASM compile caches privilege mode single left; split makes its own", "caches", res.ForgottenCaches,
			"cache_root", f.WasmCacheRoot)
	}
	for _, e := range res.CacheErrors {
		log.Warn("left a WASM compile cache privilege mode single made; its workers compile without it", "error", e)
	}
	if res.SpillFolders > 0 || res.SpillFiles > 0 || res.SpillLeft > 0 {
		log.Info("gave the WASM audit spill folders privilege mode single left split's layout; the drain reads them now",
			"folders", res.SpillFolders, "files", res.SpillFiles, "left_as_they_were", res.SpillLeft, "spill_root", f.WasmSpillRoot)
	}
	for _, e := range res.SpillErrors {
		log.Warn("left a WASM audit spill folder privilege mode single made; its records wait for the next start", "error", e)
	}
	// Quiet once there is nothing left to move: this runs at every start.
	if res.Changed > 0 || res.SkippedLinks > 0 {
		log.Info("gave root's files in the agent's folders to the agent", "uid", f.UID, "gid", f.GID,
			"changed", res.Changed, "walked", res.Walked, "left_with_a_second_name", res.SkippedLinks,
			"other_file_systems", res.SkippedMounts, "folders", f.Dirs)
	}
	return 0
}

// stopSingleWasmWorkers stops the WASM workers privilege mode single left
// running (rootd.StopSingleWasmWorkers), and says what it did. It never
// stops the start: a worker it could not stop is said, and the next start
// tries again.
func stopSingleWasmWorkers(getenv func(string) string, log *slog.Logger) {
	w, err := rootd.SingleWasmWorkersFromEnv(getenv)
	if err != nil {
		log.Warn("cannot look for the WASM workers privilege mode single started", "error", err)
		return
	}
	res := stopSingleWorkers(w)
	for _, p := range res.Stopped {
		log.Info("stopped a WASM worker privilege mode single started; sandboxd starts its sandboxes again in split",
			"pid", p.PID, "resident_host", p.Resident, "socket", p.Socket)
	}
	for _, p := range res.Left {
		log.Warn("left a process in the WASM workers' cgroup that is not a WASM worker",
			"pid", p.PID, "exe", p.Exe, "reason", p.Why, "cgroup", w.Dir())
	}
	for _, e := range res.Errors {
		log.Warn("a WASM worker privilege mode single started may still run; the next start tries again", "error", e)
	}
	if len(res.Stopped)+len(res.Left)+len(res.Errors) > 0 {
		log.Info("looked for the WASM workers privilege mode single started", "stopped", len(res.Stopped),
			"left", len(res.Left), "errors", len(res.Errors), "cgroup", w.Dir())
	}
}

// stopSingleV8Groups stops the V8 group hosts privilege mode single left
// running (rootd.StopSingleV8Groups), and says what it did. Like the WASM
// stop, it never stops the start.
func stopSingleV8Groups(getenv func(string) string, log *slog.Logger) {
	g, err := rootd.SingleV8GroupsFromEnv(getenv)
	if err != nil {
		log.Warn("cannot look for the V8 group hosts privilege mode single started", "error", err)
		return
	}
	res := stopSingleV8(g)
	for _, p := range res.Stopped {
		log.Info("stopped a V8 group host privilege mode single started; its sandboxes start a fresh isolate in split on their next request",
			"pid", p.PID, "group", p.Group, "cgroup", p.Cgroup)
	}
	for _, p := range res.Left {
		log.Warn("left a process in a V8 group's cgroup that is not the workerd privilege mode single started",
			"pid", p.PID, "exe", p.Exe, "root", p.Root, "reason", p.Why, "cgroup", p.Cgroup)
	}
	for _, e := range res.Errors {
		log.Warn("a V8 group host privilege mode single started may still run; the next start tries again", "error", e)
	}
	if len(res.Stopped)+len(res.Left)+len(res.Errors) > 0 {
		log.Info("looked for the V8 group hosts privilege mode single started", "stopped", len(res.Stopped),
			"left", len(res.Left), "errors", len(res.Errors), "cgroups_removed", len(res.Removed),
			"jail_cgroup_root", g.JailRoot, "hosts_cgroup", g.Hosts)
	}
}
