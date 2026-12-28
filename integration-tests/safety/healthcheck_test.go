package safety

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// install.sh writes sandboxd-healthcheck, which a 30-second timer runs. Two
// live incidents shape it:
//
//   - UC-301: a node whose key store was unreachable at boot (wrapped
//     server-key custody, plans/customer-key-custody.md §3) fails its starts
//     past systemd's StartLimitBurst and is then never restarted by systemd
//     again. The script must start a FAILED unit again, and must leave alone
//     a unit an operator stopped (inactive), disabled or masked: lost-quorum
//     recovery keeps an old server off its old Raft log that way.
//   - The bank flagship ramp (2026-11-01): one /health probe that timed out
//     under a list storm restarted an alive, busy node; the restart's stop
//     ran into SIGKILL, and the next timer run — due at once — saw the new
//     daemon 50 ms into its boot, got "connection refused", and restarted it
//     again. The script must restart only a daemon that has stopped
//     answering its liveness socket for 3 probes in a row over 90 s, of the
//     same run, past its boot grace, with no restart already under way.
//
// Checked here against fake systemctl, curl, ps, date, flock and logger on
// PATH; each case runs the script once per timer tick against one state
// directory, as the timer does.

const fakeSystemctl = `#!/usr/bin/env bash
printf 'systemctl %s\n' "$*" >>"$FAKE_LOG"
unit="$FAKE_UNIT"
enabled="${FAKE_ENABLED:-enabled}"
# FAKE_DIR/operator: the operator's disable --now sandboxd has landed (see
# fakeLogger and the fake ps). From then on the unit reads disabled and inactive, and a
# reset-failed, start or restart after it is marked: it undid that stop.
if [[ -f "$FAKE_DIR/operator" ]]; then
  unit=inactive
  enabled=disabled
  case " $* " in
    *" reset-failed "* | *" start "* | *" restart "*) printf 'ACTED AFTER THE OPERATOR DISABLED IT: systemctl %s\n' "$*" >>"$FAKE_LOG" ;;
  esac
fi
case "$1" in
  is-failed) [[ "$unit" == failed ]] ;;
  show)
    case "$3" in
      ActiveState) printf '%s\n' "$unit" ;;
      ExecMainStatus) printf '%s\n' "${FAKE_EXIT_STATUS:-1}" ;;
      MainPID) printf '4242\n' ;;
      InvocationID)
        # FAKE_INVOCATION_LATER, when set, is what every read after the
        # first returns: a restart that began while the probe ran.
        n=$(cat "$FAKE_DIR/inv-reads" 2>/dev/null || echo 0)
        echo $((n + 1)) >"$FAKE_DIR/inv-reads"
        if [[ "$n" -gt 0 && -n "${FAKE_INVOCATION_LATER:-}" ]]; then
          printf '%s\n' "$FAKE_INVOCATION_LATER"
        else
          printf '%s\n' "$FAKE_INVOCATION"
        fi ;;
    esac ;;
  list-jobs) [[ -z "${FAKE_JOBS:-}" ]] || printf '%s\n' "$FAKE_JOBS" ;;
  is-enabled)
    printf '%s\n' "$enabled"
    case "$enabled" in disabled|masked|masked-runtime) exit 1 ;; esac ;;
  *) exit 0 ;;
esac
`

const fakeCurl = `#!/usr/bin/env bash
printf 'curl %s\n' "$*" >>"$FAKE_LOG"
case " $* " in
  *" --unix-socket "*) [[ "$FAKE_LIVE" == 1 ]] || exit 28 ;;
  *) [[ "$FAKE_HEALTHY" == 1 ]] || exit 7 ;;
esac
`

const fakeLogger = `#!/usr/bin/env bash
printf 'logger %s\n' "$*" >>"$FAKE_LOG"
# FAKE_DISABLE_ON_LOG=1: the operator's systemctl disable --now sandboxd
# lands while this call waits on the journal, as on a live box.
if [[ "${FAKE_DISABLE_ON_LOG:-}" == 1 ]]; then
  : >"$FAKE_DIR/operator"
fi
`

// fakeRunuser logs the user and runs the command, as runuser -u USER -- does.
const fakeRunuser = `#!/usr/bin/env bash
printf 'runuser %s\n' "$*" >>"$FAKE_LOG"
[[ "$1" == -u && "$3" == -- ]] || exit 2
shift 3
exec "$@"
`

// healthcheckScript is the script install.sh writes, read out of its heredoc.
func healthcheckScript(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "scripts", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	const start = `cat > "$INSTALL_PREFIX/sandboxd-healthcheck" <<'EOF'` + "\n"
	_, body, ok := strings.Cut(string(raw), start)
	if !ok {
		t.Fatal("install.sh no longer writes sandboxd-healthcheck from a heredoc")
	}
	body, _, ok = strings.Cut(body, "\nEOF\n")
	if !ok {
		t.Fatal("the sandboxd-healthcheck heredoc has no end")
	}
	return body + "\n"
}

// watchdogRig is one node: fake tools on PATH, a liveness socket path, and a
// state directory that survives between ticks.
type watchdogRig struct {
	t      *testing.T
	script string
	bin    string
	dir    string
	socket string
}

func newWatchdogRig(t *testing.T) *watchdogRig {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	fakes := map[string]string{
		"systemctl": fakeSystemctl,
		"curl":      fakeCurl,
		"logger":    fakeLogger,
		"runuser":   fakeRunuser,
		// ps -o etimes= -p PID: the daemon's age in seconds. With
		// FAKE_DISABLE_ON_PS=1 the operator's disable --now sandboxd lands
		// here, after the probe and before the restart path's last look.
		"ps": "#!/usr/bin/env bash\nif [[ \"${FAKE_DISABLE_ON_PS:-}\" == 1 ]]; then : >\"$FAKE_DIR/operator\"; fi\nprintf '%s\\n' \"${FAKE_AGE:-3600}\"\n",
		// date +%s: the tick's clock.
		"date":  "#!/usr/bin/env bash\nprintf '%s\\n' \"$FAKE_NOW\"\n",
		"flock": "#!/usr/bin/env bash\nexit 0\n",
	}
	for name, body := range fakes {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	script := filepath.Join(dir, "sandboxd-healthcheck")
	if err := os.WriteFile(script, []byte(healthcheckScript(t)), 0o755); err != nil {
		t.Fatal(err)
	}
	// A Unix socket path must stay short (about 104 bytes on macOS).
	sockDir, err := os.MkdirTemp("", "wd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	return &watchdogRig{t: t, script: script, bin: bin, dir: dir, socket: filepath.Join(sockDir, "live.sock")}
}

// withSocket makes the liveness socket exist, as a daemon that has one does.
func (r *watchdogRig) withSocket() {
	r.t.Helper()
	ln, err := net.Listen("unix", r.socket)
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { _ = ln.Close() })
}

// tick is one timer run. It returns the calls the script made.
type tick struct {
	unit       string // the unit's ActiveState ("failed" for is-failed)
	live       bool   // the liveness probe answers
	healthy    bool   // /health answers (the fallback probe)
	now        int    // date +%s
	age        int    // the daemon's age in seconds
	invocation string
	later      string // InvocationID on every read after the first
	jobs       string // queued jobs on the unit
	exitStatus string // the unit's ExecMainStatus ("" reads 1)
	enabled    string // systemctl is-enabled ("" reads enabled)
	env        []string
}

func (r *watchdogRig) tick(tk tick) string {
	r.t.Helper()
	log := filepath.Join(r.t.TempDir(), "log")
	if tk.invocation == "" {
		tk.invocation = "inv-a"
	}
	if tk.age == 0 {
		tk.age = 3600
	}
	b := func(v bool) string {
		if v {
			return "1"
		}
		return "0"
	}
	fakeDir := r.t.TempDir()
	cmd := exec.Command("bash", r.script)
	cmd.Env = append(os.Environ(),
		"PATH="+r.bin+":"+os.Getenv("PATH"),
		"SANDBOXD_HEALTHCHECK_STATE_DIR="+filepath.Join(r.dir, "state"),
		"SB_LIVENESS_SOCKET="+r.socket,
		"FAKE_LOG="+log, "FAKE_DIR="+fakeDir,
		"FAKE_UNIT="+tk.unit, "FAKE_LIVE="+b(tk.live), "FAKE_HEALTHY="+b(tk.healthy),
		"FAKE_NOW="+strconv.Itoa(tk.now), "FAKE_AGE="+strconv.Itoa(tk.age),
		"FAKE_INVOCATION="+tk.invocation, "FAKE_INVOCATION_LATER="+tk.later, "FAKE_JOBS="+tk.jobs,
		"FAKE_EXIT_STATUS="+tk.exitStatus, "FAKE_ENABLED="+tk.enabled,
	)
	cmd.Env = append(cmd.Env, tk.env...)
	if out, err := cmd.CombinedOutput(); err != nil {
		r.t.Fatalf("healthcheck exited %v:\n%s", err, out)
	}
	calls, _ := os.ReadFile(log)
	return string(calls)
}

const restartCall = "systemctl --no-block restart sandboxd.service"

func mustCall(t *testing.T, calls string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(calls, w) {
			t.Errorf("want a call %q; calls:\n%s", w, calls)
		}
	}
}

func mustNotCall(t *testing.T, calls string, never ...string) {
	t.Helper()
	for _, n := range never {
		if strings.Contains(calls, n) {
			t.Errorf("unexpected call %q; calls:\n%s", n, calls)
		}
	}
}

func TestHealthcheckRestartsAFailedUnitOnly(t *testing.T) {
	cases := []struct {
		name        string
		tk          tick
		want, never []string
	}{
		{name: "failed past the start limit is started again", tk: tick{unit: "failed"},
			want: []string{"systemctl reset-failed sandboxd.service", "systemctl start sandboxd.service", "was failed; reset it and started it again"}, never: []string{"curl ", "restart"}},
		{name: "failed and enabled is started again", tk: tick{unit: "failed", enabled: "enabled"},
			want: []string{"systemctl is-enabled sandboxd.service", "systemctl reset-failed sandboxd.service", "systemctl start sandboxd.service"}, never: []string{"curl ", "restart"}},
		// An operator's disable or mask keeps it down: lost-quorum recovery
		// keeps an old server off its old Raft log this way.
		{name: "failed and disabled is left alone", tk: tick{unit: "failed", enabled: "disabled"},
			want: []string{"systemctl is-enabled sandboxd.service", "is failed and disabled, so it is left stopped"}, never: []string{"reset-failed", "systemctl start", "restart", "curl "}},
		{name: "failed and masked is left alone", tk: tick{unit: "failed", enabled: "masked"},
			want: []string{"is failed and masked, so it is left stopped"}, never: []string{"reset-failed", "systemctl start", "restart", "curl "}},
		{name: "failed and masked for this boot is left alone", tk: tick{unit: "failed", enabled: "masked-runtime"},
			want: []string{"is failed and masked-runtime, so it is left stopped"}, never: []string{"reset-failed", "systemctl start", "restart", "curl "}},
		{name: "stopped by an operator is left alone", tk: tick{unit: "inactive"},
			never: []string{"reset-failed", "systemctl start", "restart", "curl "}},
		{name: "a start under way is left alone", tk: tick{unit: "activating"},
			never: []string{"systemctl start", "restart", "curl "}},
		{name: "a stop under way is left alone", tk: tick{unit: "deactivating"},
			never: []string{"systemctl start", "restart", "curl "}},
		{name: "a queued restart is not doubled", tk: tick{unit: "active", jobs: "1234 sandboxd.service restart waiting"},
			never: []string{"restart sandboxd", "curl "}},
		{name: "active and alive is left alone", tk: tick{unit: "active", live: true},
			want: []string{"curl ", "--unix-socket"}, never: []string{"reset-failed", "systemctl start", "restart"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rig := newWatchdogRig(t)
			rig.withSocket()
			calls := rig.tick(tc.tk)
			mustCall(t, calls, tc.want...)
			mustNotCall(t, calls, tc.never...)
			// The last look comes right before acting.
			if i, j := strings.Index(calls, "systemctl is-enabled"), strings.Index(calls, "systemctl reset-failed"); j >= 0 && (i < 0 || i > j) {
				t.Errorf("reset-failed without a look at is-enabled first; calls:\n%s", calls)
			}
			if strings.Contains(calls, "systemctl start sandboxd.service") {
				nothingBetweenLookAndAct(t, calls, "systemctl is-enabled", "systemctl start sandboxd.service")
			}
		})
	}
}

// nothingBetweenLookAndAct fails if a log call sits between the act and the
// last look before it. logger can wait on the journal, and an operator's
// stop that lands in that wait is undone by the act.
func nothingBetweenLookAndAct(t *testing.T, calls, look, act string) {
	t.Helper()
	j := strings.Index(calls, act)
	if j < 0 {
		t.Errorf("no %q; calls:\n%s", act, calls)
		return
	}
	i := strings.LastIndex(calls[:j], look)
	if i < 0 {
		t.Errorf("%q without %q before it; calls:\n%s", act, look, calls)
		return
	}
	if strings.Contains(calls[i:j], "logger ") {
		t.Errorf("a log call between %q and %q; calls:\n%s", look, act, calls)
	}
}

// On a live systemd 255 box, logger waited on the journal, the operator's
// disable --now sandboxd landed in that wait, and the start that came after
// the log started sandboxd again, 3 times of 3. Here the operator's disable
// lands in the run's first log call: no reset-failed, start or restart may
// come after it. The act comes right after its last look, and the log after
// the act, so a disable landing in the log stops what was just started.
func TestHealthcheckActsRightAfterItsLastLook(t *testing.T) {
	disable := []string{"FAKE_DISABLE_ON_LOG=1"}
	t.Run("a failed unit", func(t *testing.T) {
		rig := newWatchdogRig(t)
		rig.withSocket()
		calls := rig.tick(tick{unit: "failed", env: disable})
		mustCall(t, calls, "systemctl start sandboxd.service", "was failed; reset it and started it again")
		mustNotCall(t, calls, "ACTED AFTER")
		nothingBetweenLookAndAct(t, calls, "systemctl is-enabled", "systemctl reset-failed sandboxd.service")
		nothingBetweenLookAndAct(t, calls, "systemctl is-enabled", "systemctl start sandboxd.service")
	})
	t.Run("a restart after a streak", func(t *testing.T) {
		rig := newWatchdogRig(t)
		rig.withSocket()
		for _, now := range []int{1000, 1030, 1060} {
			rig.tick(tick{unit: "active", now: now})
		}
		calls := rig.tick(tick{unit: "active", now: 1090, env: disable})
		mustCall(t, calls, restartCall, "restarting sandboxd.service")
		mustNotCall(t, calls, "ACTED AFTER")
		nothingBetweenLookAndAct(t, calls, "systemctl show -p ActiveState", restartCall)
	})
	// The operator's disable lands before the look, on the tick the streak
	// is due. systemd keeps a unit's InvocationID after a stop (seen on the
	// box), so only the look's ActiveState half can see it.
	t.Run("a disable before the look", func(t *testing.T) {
		rig := newWatchdogRig(t)
		rig.withSocket()
		for _, now := range []int{1000, 1030, 1060} {
			rig.tick(tick{unit: "active", now: now})
		}
		calls := rig.tick(tick{unit: "active", now: 1090, env: []string{"FAKE_DISABLE_ON_PS=1"}})
		mustNotCall(t, calls, "restart sandboxd", "ACTED AFTER")
		// The run reached the look: one ActiveState read before the probe,
		// one in the look.
		if n := strings.Count(calls, "systemctl show -p ActiveState"); n != 2 {
			t.Errorf("ActiveState read %d times, want 2 (the run did not reach its last look); calls:\n%s", n, calls)
		}
	})
}

// A cluster server whose build is below the cluster's active version exits
// 78, and its unit does not restart it: the same build would refuse again
// (cmd/sandboxd exitBelowActiveVersion). The watchdog leaves it failed too,
// and says so once for each failed run, not every 30 s. Any other failure
// is still reset and started again.
func TestHealthcheckLeavesAServerBelowTheActiveVersionStopped(t *testing.T) {
	rig := newWatchdogRig(t)
	rig.withSocket()
	const said = "below the cluster's active version, so it is left stopped"
	never := []string{"reset-failed", "systemctl start", "restart", "curl "}

	calls := rig.tick(tick{unit: "failed", exitStatus: "78", invocation: "inv-a"})
	mustCall(t, calls, said)
	mustNotCall(t, calls, never...)
	for range 2 {
		calls = rig.tick(tick{unit: "failed", exitStatus: "78", invocation: "inv-a"})
		mustNotCall(t, calls, append(never, said)...)
	}
	// An operator started the same build again, and it refused again.
	calls = rig.tick(tick{unit: "failed", exitStatus: "78", invocation: "inv-b"})
	mustCall(t, calls, said)
	mustNotCall(t, calls, never...)

	calls = rig.tick(tick{unit: "failed", exitStatus: "1", invocation: "inv-c"})
	mustCall(t, calls, "systemctl reset-failed sandboxd.service", "systemctl start sandboxd.service")
	mustNotCall(t, calls, said)
}

// The ramp's failure: a daemon slow to answer once is busy, not dead. Only a
// streak of 3 failed probes of one run, over at least 90 s, restarts it, and
// the restart does not wait for systemd (a 30 s stop must not keep the
// watchdog running into its own next tick).
func TestHealthcheckRestartsOnlyAfterAStreakOverTime(t *testing.T) {
	rig := newWatchdogRig(t)
	rig.withSocket()
	for i, now := range []int{1000, 1030, 1060} {
		calls := rig.tick(tick{unit: "active", now: now})
		mustCall(t, calls, "--unix-socket", "liveness probe failed ("+strconv.Itoa(i+1)+" in a row")
		mustNotCall(t, calls, "restart sandboxd")
	}
	calls := rig.tick(tick{unit: "active", now: 1090})
	mustCall(t, calls, restartCall, "4 times in a row over 90s")
	mustNotCall(t, calls, "systemctl restart sandboxd.service")

	// The streak was cleared with the restart: the next failure starts over.
	calls = rig.tick(tick{unit: "active", now: 1120})
	mustCall(t, calls, "liveness probe failed (1 in a row")
	mustNotCall(t, calls, "restart sandboxd")
}

// Three quick failures are not enough on their own: the window matters, so a
// burst of slow answers inside one minute never restarts.
func TestHealthcheckNeedsTheWholeWindow(t *testing.T) {
	rig := newWatchdogRig(t)
	rig.withSocket()
	for _, now := range []int{1000, 1010, 1020, 1030, 1040, 1080} {
		mustNotCall(t, rig.tick(tick{unit: "active", now: now}), "restart sandboxd")
	}
	mustCall(t, rig.tick(tick{unit: "active", now: 1090}), restartCall)
}

// One answered probe ends the streak.
func TestHealthcheckAnAnswerResetsTheStreak(t *testing.T) {
	rig := newWatchdogRig(t)
	rig.withSocket()
	for _, tk := range []tick{
		{unit: "active", now: 1000}, {unit: "active", now: 1030}, {unit: "active", now: 1060, live: true},
		{unit: "active", now: 1090}, {unit: "active", now: 1120},
	} {
		mustNotCall(t, rig.tick(tk), "restart sandboxd")
	}
}

// Failures of an earlier run of the daemon say nothing about the new one: a
// streak is tied to the unit's InvocationID.
func TestHealthcheckStreakBelongsToOneDaemonRun(t *testing.T) {
	rig := newWatchdogRig(t)
	rig.withSocket()
	for _, now := range []int{1000, 1030, 1060} {
		rig.tick(tick{unit: "active", now: now, invocation: "inv-a"})
	}
	calls := rig.tick(tick{unit: "active", now: 1090, invocation: "inv-b"})
	mustCall(t, calls, "liveness probe failed (1 in a row")
	mustNotCall(t, calls, "restart sandboxd")
}

// The ramp's second restart, replayed: right after a restart the new daemon
// has no listener yet. Whatever it answers, a daemon in its first two
// minutes is never restarted — and with no liveness socket the probe falls
// back to /health on the API port.
func TestHealthcheckNeverRestartsABootingDaemon(t *testing.T) {
	rig := newWatchdogRig(t) // no socket: the daemon has not made it yet
	for i, now := range []int{1000, 1030, 1060, 1090, 1110} {
		calls := rig.tick(tick{unit: "active", now: now, age: 5 + 25*i, invocation: "inv-new"})
		mustCall(t, calls, "curl ", "127.0.0.1:21212/health", "never restarted")
		mustNotCall(t, calls, "restart sandboxd", "--unix-socket")
	}
	// Past the grace, the same unanswered streak restarts it.
	mustCall(t, rig.tick(tick{unit: "active", now: 1140, age: 150, invocation: "inv-new"}), restartCall)
}

// A restart that began while the probe ran is not repeated.
func TestHealthcheckLastLookBeforeRestarting(t *testing.T) {
	rig := newWatchdogRig(t)
	rig.withSocket()
	for _, now := range []int{1000, 1030, 1060} {
		rig.tick(tick{unit: "active", now: now})
	}
	calls := rig.tick(tick{unit: "active", now: 1090, later: "inv-b"})
	mustNotCall(t, calls, "restart sandboxd")
}

// An old daemon (or SB_LIVENESS_SOCKET=off) has no socket: /health is the
// probe, with the same streak rule.
func TestHealthcheckFallsBackToHealthWithoutASocket(t *testing.T) {
	rig := newWatchdogRig(t)
	calls := rig.tick(tick{unit: "active", healthy: true, now: 1000})
	mustCall(t, calls, "127.0.0.1:21212/health")
	mustNotCall(t, calls, "--unix-socket", "restart sandboxd")
	for _, now := range []int{1030, 1060, 1090} {
		mustNotCall(t, rig.tick(tick{unit: "active", now: now}), "restart sandboxd")
	}
	mustCall(t, rig.tick(tick{unit: "active", now: 1120}), restartCall)
}

// In privilege mode split the liveness socket is in /run/sandboxd, which
// sandboxd's user owns and could fill with a link, so the probe runs as that
// user and root never connects there. Single probes as root, as before.
func TestHealthcheckProbesAsSandboxdInSplit(t *testing.T) {
	rig := newWatchdogRig(t)
	rig.withSocket()
	split := []string{"SB_PRIVILEGE_MODE=split"}
	calls := rig.tick(tick{unit: "active", live: true, now: 1000, env: split})
	mustCall(t, calls, "runuser -u sandboxd -- test -S "+rig.socket,
		"runuser -u sandboxd -- curl -fsS --max-time 10 --unix-socket "+rig.socket)
	mustNotCall(t, calls, "restart sandboxd")
	// A dead daemon still counts in split: three failed probes, then a restart.
	for _, now := range []int{1030, 1060, 1090} {
		mustNotCall(t, rig.tick(tick{unit: "active", now: now, env: split}), "restart sandboxd")
	}
	mustCall(t, rig.tick(tick{unit: "active", now: 1120, env: split}), restartCall)

	single := newWatchdogRig(t)
	single.withSocket()
	calls = single.tick(tick{unit: "active", live: true, now: 1000})
	mustCall(t, calls, "curl -fsS --max-time 10 --unix-socket "+single.socket)
	mustNotCall(t, calls, "runuser")
}

// healthcheckTimer is the sandboxd-healthcheck.timer unit install.sh writes.
func healthcheckTimer(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "scripts", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	_, body, ok := strings.Cut(string(raw), "cat > /etc/systemd/system/sandboxd-healthcheck.timer <<EOF\n")
	if !ok {
		t.Fatal("install.sh no longer writes sandboxd-healthcheck.timer from a heredoc")
	}
	body, _, ok = strings.Cut(body, "\nEOF\n")
	if !ok {
		t.Fatal("the sandboxd-healthcheck.timer heredoc has no end")
	}
	return body + "\n"
}

// lost-quorum-recovery.md turns the timer off and on again. On systemd 255
// a timer that was off for a while came back "elapsed" with no next run
// (its Persistent stamp counted OnBootSec as fired, and OnUnitActiveSec had
// no base), so the watchdog never ran again. OnActiveSec starts the cycle
// on every start of the timer, the join line's included. That first run
// can come early in sandboxd's life: there the watchdog only records a
// failed probe, and never restarts.
func TestHealthcheckTimerStartsItsCycleOnAnyStart(t *testing.T) {
	unit := healthcheckTimer(t)
	for _, line := range []string{"OnActiveSec=30s", "OnUnitActiveSec=30s", "OnBootSec=45s", "Persistent=true", "Unit=sandboxd-healthcheck.service", "WantedBy=timers.target"} {
		if !strings.Contains(unit, "\n"+line+"\n") {
			t.Errorf("sandboxd-healthcheck.timer has no %q line:\n%s", line, unit)
		}
	}

	// The run 30 s after a start of the timer, with sandboxd 30 s old and
	// not answering: recorded, not restarted.
	rig := newWatchdogRig(t)
	rig.withSocket()
	calls := rig.tick(tick{unit: "active", now: 1000, age: 30, invocation: "inv-new"})
	mustCall(t, calls, "never restarted")
	mustNotCall(t, calls, "restart sandboxd", "start sandboxd")
	streak, err := os.ReadFile(filepath.Join(rig.dir, "state", "streak"))
	if err != nil || string(streak) != "inv-new 1 1000\n" {
		t.Fatalf("streak = %q, %v; want the failed probe recorded", streak, err)
	}
}
