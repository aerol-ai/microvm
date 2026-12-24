package nodeupgrade

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// RecoverResult is what boot recovery did with one unfinished op.
type RecoverResult struct {
	Op     string
	Result string // ResultCompletedAtBoot or ResultRevertedAtBoot
	// RevertedSandboxd is true when the sandboxd binary itself was put
	// back: the process that ran recovery is the newer binary and must
	// exit so systemd starts the previous one.
	RevertedSandboxd bool
	Err              error
}

// Recover resolves every unfinished upgrade in stateDir at sandboxd start
// (§6.3, "a reboot mid-swap"): an op whose new files are all in place is
// marked done, and any other has the files it already swapped put back and
// is marked failed, so a node never runs a half-swapped set. An op whose
// upgrader still holds the lock is left to it. It restores a database
// backup only on a single node, when the files going back could not open
// the database otherwise (oneway.go); in a cluster it cannot tell what the
// new binary's boot work already did.
//
// p is this node's own layout, from its settings: the upgrade folder, the
// database and the installed files. A record is a file on disk, so the
// paths in it are never trusted: the database restored is p.DBPath, a
// backup must sit in p.StateDir (checkBackupPath), and a record that names
// a file anywhere but where this node installs that file is left alone
// (checkRecordPaths).
func Recover(ctx context.Context, p Paths, host Host, out io.Writer) ([]RecoverResult, error) {
	stateDir := p.StateDir
	if _, err := os.Stat(stateDir); err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	lk, err := acquireLock(stateDir, "")
	if err != nil {
		if errors.Is(err, ErrBusy) {
			// The upgrader that started this sandboxd is still running.
			return nil, nil
		}
		return nil, err
	}
	defer lk.release()
	states, err := listStates(stateDir)
	if err != nil {
		return nil, err
	}
	u := &Upgrader{Paths: p, Host: host, Out: out}
	var results []RecoverResult
	for _, st := range states {
		if st.terminal() {
			continue
		}
		// At boot nothing has opened the store yet, so a database restore
		// is safe.
		reverted, err := u.resolve(ctx, st, true)
		results = append(results, RecoverResult{Op: st.Op, Result: st.Result, RevertedSandboxd: reverted, Err: err})
	}
	return results, nil
}

// resolve finishes an op whose upgrader is gone. It reports whether it put
// the sandboxd binary back. dbSafe says no sandboxd has the database open,
// so the single-node restore (oneway.go) may run; it never runs under a
// live daemon.
func (u *Upgrader) resolve(ctx context.Context, st *State, dbSafe bool) (bool, error) {
	phase := st.Phase
	if err := u.checkRecordPaths(st); err != nil {
		st.Phase, st.Result = PhaseFailed, ResultFailed
		st.Error = "left as it is: " + err.Error()
		u.logf("upgrade op %s: %v; its files are left as they are", st.Op, err)
		return false, errors.Join(err, u.save(st))
	}
	var problems []error
	revertedSandboxd := false
	// A move of Caddy's admin API to TCP that started is finished, whichever
	// way the op settles: every build reaches TCP, and Caddy, the Caddyfile
	// and sandboxd's env files agree again before any of them restarts.
	if st.CaddyAdmin == caddyAdminMoving {
		if err := u.moveCaddyAdminToTCP(ctx, st); err != nil {
			problems = append(problems, err)
		}
	}
	if phase != PhaseRevert && allNewInPlace(st) {
		if st.CaddyRestart && !st.CaddyRestarted {
			if err := u.Host.RestartUnit(ctx, caddyUnit); err != nil {
				problems = append(problems, err)
			} else {
				st.CaddyRestarted = true
			}
		}
		if st.GatewayRestart && !st.GatewayRestarted {
			if err := u.Host.RestartUnit(ctx, gatewayUnit); err != nil {
				problems = append(problems, err)
			} else {
				st.GatewayRestarted = true
			}
		}
		if st.RootdRestart && !st.RootdRestarted {
			if err := u.Host.RestartUnit(ctx, rootdUnit); err != nil {
				problems = append(problems, err)
			} else {
				st.RootdRestarted = true
			}
		}
		if st.HostApply == HostApplyPending {
			u.logf("warning: upgrade op %s finished at boot without its host setup; run `sudo sandboxd host apply` and restart sandboxd", st.Op)
		}
		st.Phase, st.Result, st.RestoreStarted = PhaseDone, ResultCompletedAtBoot, false
		u.logf("upgrade op %s to %s was interrupted at %s with every new file in place; marked done", st.Op, st.Version, phase)
	} else {
		// A revert under way is carried on; anything else short of every
		// new file is undone.
		for i := len(swapOrder) - 1; i >= 0; i-- {
			f := st.file(swapOrder[i])
			if f == nil || !f.Changed {
				continue
			}
			cur, err := fileSHA256(f.Path)
			if err != nil {
				problems = append(problems, err)
				continue
			}
			if cur != f.SHA256 {
				continue // never swapped, or already put back
			}
			if err := putBack(f.Path, f.PrevSHA256, f.Role); err != nil {
				problems = append(problems, fmt.Errorf("put back %s: %w", f.Path, err))
				continue
			}
			f.Swapped = false
			if f.Role == roleSandboxd {
				revertedSandboxd = true
			}
		}
		// The files going back need a database they can open (oneway.go):
		// a single-node rollback that put an older backup in place needs
		// the database as the op found it, and a single-node upgrade whose
		// new binary ran one-way migrations needs the backup. Only while
		// the sandboxd on disk is the one this op replaced: a record left
		// behind by a dead upgrader and settled later, after another
		// upgrade moved the node on, must never bring a stale backup back.
		restore := st.RestoreStarted
		if !restore && !st.Rollback && !st.BackupRestored && st.BackupPath != "" {
			restore = len(u.singleNodeOneWaySince(ctx, st, st.BackupPath, u.Paths.DBPath)) > 0
		}
		if restore && !dbSafe {
			u.logf("warning: upgrade op %s: sandboxd is running, so its database backup %s was not put back; restart sandboxd to settle it at boot", st.Op, st.BackupPath)
			restore = false
		}
		if restore && st.BackupPath != "" && u.Paths.DBPath != "" && onOpsPrevSandboxd(st) {
			if err := restoreBackup(u.Paths.StateDir, st.BackupPath, u.Paths.DBPath); err != nil {
				problems = append(problems, fmt.Errorf("restore %s: %w", st.BackupPath, err))
			} else {
				st.BackupRestored, st.RestoreStarted = true, false
				u.logf("upgrade op %s: restored the database from %s", st.Op, st.BackupPath)
			}
		}
		// Services restarted onto the new files run them; restart them
		// onto the old ones.
		if st.GatewayRestarted {
			if err := u.Host.RestartUnit(ctx, gatewayUnit); err != nil {
				problems = append(problems, err)
			}
		}
		if st.CaddyRestarted {
			if err := u.Host.RestartUnit(ctx, caddyUnit); err != nil {
				problems = append(problems, err)
			}
		}
		if st.RootdRestarted {
			if err := u.Host.RestartUnit(ctx, rootdUnit); err != nil {
				problems = append(problems, err)
			}
		}
		msg := fmt.Sprintf("interrupted at %s; the files it had swapped were put back", phase)
		if st.Error != "" {
			msg = st.Error + "; " + msg
		}
		st.Phase, st.Result, st.Error = PhaseFailed, ResultRevertedAtBoot, msg
		u.logf("upgrade op %s to %s was interrupted at %s; put the previous files back", st.Op, st.Version, phase)
	}
	// A copy a crash left half-way beside an installed file.
	for _, f := range st.Files {
		if f.Path != "" {
			_ = os.Remove(f.Path + ".new")
		}
	}
	if err := u.save(st); err != nil {
		problems = append(problems, err)
	}
	return revertedSandboxd, errors.Join(problems...)
}

// resolveAbandoned settles every unfinished op in the state directory. The
// caller holds the lock, so each was left by an upgrader that is gone.
func (u *Upgrader) resolveAbandoned(ctx context.Context) error {
	states, err := listStates(u.Paths.StateDir)
	if err != nil {
		return err
	}
	dbSafe := !u.Host.UnitActive(ctx, sandboxdUnit)
	for _, st := range states {
		if st.terminal() {
			continue
		}
		u.logf("op %s was left at %s by an upgrader that is gone; settling it first", st.Op, st.Phase)
		if _, err := u.resolve(ctx, st, dbSafe); err != nil {
			return fmt.Errorf("settle op %s, left by an upgrader that is gone: %w", st.Op, err)
		}
	}
	return nil
}

// onOpsPrevSandboxd reports whether the sandboxd on disk is the one st
// replaced, the binary that runs once its files are back.
func onOpsPrevSandboxd(st *State) bool {
	f := st.file(roleSandboxd)
	if f == nil || !f.Changed || f.PrevSHA256 == "" {
		return false
	}
	cur, err := fileSHA256(f.Path)
	return err == nil && cur == f.PrevSHA256
}

// allNewInPlace reports whether every file the op changes is installed
// with its new content. sandboxd is swapped last, so a new sandboxd on
// disk normally means the rest are new too.
func allNewInPlace(st *State) bool {
	for _, f := range st.Files {
		if f.Path == "" || !f.Changed {
			continue
		}
		if cur, _ := fileSHA256(f.Path); cur != f.SHA256 {
			return false
		}
	}
	return true
}

// rolePath is where this node installs the file of role, or "" when
// it installs none (no Caddy, no root helper, no Firecracker).
func (u *Upgrader) rolePath(role string) string { return u.Paths.rolePath(role) }

func (p Paths) rolePath(role string) string {
	switch role {
	case roleSandboxd:
		return p.Sandboxd
	case roleToolboxd:
		return p.Toolboxd
	case roleCaddy:
		return p.Caddy
	case roleRootd, roleRootdManifest, roleRootdSig:
		if p.RootdDir == "" {
			return ""
		}
		return filepath.Join(p.RootdDir, role)
	case roleFirecracker:
		return p.Firecracker
	case roleJailer:
		return p.Jailer
	case roleKernel:
		return p.Kernel
	case roleKernelConfig:
		if p.Kernel == "" {
			return ""
		}
		return p.Kernel + configSuffix
	}
	return ""
}

// checkRecordPaths refuses a record that names, for any file it changed,
// another path than the one this node installs that file at. Settling an
// op copies files over those paths as root, so the record is held to the
// node's own layout, never taken at its word.
func (u *Upgrader) checkRecordPaths(st *State) error {
	for _, f := range st.Files {
		if f.Path == "" {
			continue
		}
		want := u.rolePath(f.Role)
		if want == "" || filepath.Clean(f.Path) != filepath.Clean(want) {
			return fmt.Errorf("the record names %s for %s, and this node installs %s at %q", f.Path, f.Role, f.Role, want)
		}
	}
	return nil
}
