package daemon

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	fcruntime "github.com/aerol-ai/microvm/internal/runtime/firecracker"
)

// jailerUserFiles are the host's user and group files the start check
// reads, useraddBinary is the program that makes the jailer's user, and
// agentUID is sandboxd's own uid; tests point them at their own.
var (
	jailerUserFiles = struct{ users, groups string }{"/etc/passwd", "/etc/group"}
	useraddBinary   = "useradd"
	agentUID        = os.Geteuid
)

// ensureFirecrackerJailerUser settles the user the jailer runs every VM as
// and puts it in cfg before anything reads it. It runs once, at start: no
// create pays for it. Without the jailer (SB_FIRECRACKER_USE_JAILER=false,
// single mode only) there is no such user.
//
// In split the root helper always runs the jailer, as the configured ids,
// and sandboxd is not root: it only checks the user
// (fcruntime.CheckJailerUser) and stops on one that is not a user of its
// own, as every split installer writes sandboxd-jailer's ids. In single
// sandboxd is root, and a configured user that is not one of its own (uid
// 1000 on a node an older installer set up) is replaced by sandboxd-jailer,
// made here if the host has none (fcruntime.EnsureJailerUser). One line
// says so at each start until the env file names that user; the env file
// is left as it is. Either way the user must share no uid or gid with the
// V8 jail's or the WASM workers' (checkJailerPeers): config.Load compared
// only the ids as set, before any pick.
func ensureFirecrackerJailerUser(ctx context.Context, cfg *config.Config, split bool, logger *slog.Logger) error {
	if !cfg.UseJailer && !split {
		return nil
	}
	check := fcruntime.JailerUserCheck{
		UID: cfg.JailerUID, GID: cfg.JailerGID, AgentUID: agentUID(),
		UsersFile: jailerUserFiles.users, GroupsFile: jailerUserFiles.groups,
	}
	if split {
		if err := fcruntime.CheckJailerUser(check); err != nil {
			return err
		}
		return checkJailerPeers(*cfg, split, false)
	}
	u, err := fcruntime.EnsureJailerUser(check, func(groupExists bool) error { return addJailerUser(ctx, groupExists) })
	if err != nil {
		return err
	}
	if len(u.Replaced) == 0 {
		return checkJailerPeers(*cfg, split, false)
	}
	// Checked before the line below says VMs run as the pick.
	picked := *cfg
	picked.JailerUID, picked.JailerGID = u.UID, u.GID
	if err := checkJailerPeers(picked, split, true); err != nil {
		return err
	}
	logger.Warn("firecracker: new VMs run as the system user "+fcruntime.JailerUserName+", not the configured SB_JAILER_UID/SB_JAILER_GID; "+
		"VMs already running keep their user until they stop. To make this the setting, run Ansible's configure-ops.yml, "+
		"or set SB_JAILER_UID and SB_JAILER_GID to these ids in the env file that sets them (/etc/sandboxd/cluster.env on Terraform nodes)",
		"configured_uid", cfg.JailerUID, "configured_gid", cfg.JailerGID,
		"uid", u.UID, "gid", u.GID, "made_user", u.Made, "why", strings.Join(u.Replaced, "; "))
	cfg.JailerUID, cfg.JailerGID = u.UID, u.GID
	return nil
}

// checkJailerPeers refuses a jailer user that the V8 jail or the WASM
// workers run as too, by uid or by gid (config.CheckIsolateJailPeers,
// config.CheckWasmWorkerPeers): an escape from either side would reach the
// other. picked says the ids are sandboxd-jailer's, which single mode took
// in place of the ones set. Each only when its runtime drops to its user:
// V8 groups with SB_ISOLATE_USE_JAIL and WASM workers with
// SB_WASM_WORKER_DROP_PRIVS in single mode, and both always in split,
// whose root helper runs every V8 group in its jail and every WASM worker
// as its user.
func checkJailerPeers(cfg config.Config, split, picked bool) error {
	peer := config.FirecrackerJailerPeer(cfg)
	if picked {
		peer.Source = fcruntime.JailerUserName + ", which sandboxd runs every VM as in place of SB_JAILER_UID/SB_JAILER_GID"
		peer.MoveUID = "give the " + fcruntime.JailerUserName + " user another uid (usermod -u)"
		peer.MoveGID = "give the " + fcruntime.JailerUserName + " group another gid (groupmod -g)"
	}
	if cfg.EnableIsolate && (cfg.IsolateUseJail || split) {
		if err := config.CheckIsolateJailPeers(cfg.IsolateJailUID, cfg.IsolateJailGID, peer); err != nil {
			return err
		}
	}
	if cfg.EnableWasm && (cfg.WasmWorkerDropPrivs || split) {
		return config.CheckWasmWorkerPeers(cfg.WasmWorkerUID, cfg.WasmWorkerGID, peer)
	}
	return nil
}

// addJailerUser makes the jailer's system user with install.sh's command:
// no home, no login shell, a group of its own (an existing group of that
// name, when there is one, since useradd --user-group refuses to reuse it).
func addJailerUser(ctx context.Context, groupExists bool) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	args := []string{"--system", "--no-create-home", "--shell", "/usr/sbin/nologin"}
	if groupExists {
		args = append(args, "--gid", fcruntime.JailerUserName)
	} else {
		args = append(args, "--user-group")
	}
	args = append(args, fcruntime.JailerUserName)
	if out, err := exec.CommandContext(ctx, useraddBinary, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("useradd %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
