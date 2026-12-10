package safety

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// M2E_DB_WAL_LIMIT: the m2-eks kit's knob for the KVM workers' store WAL
// size limit (worker.database.walSizeLimit, SB_DB_WAL_SIZE_LIMIT), off
// unless set, as the chart ships it. Set, the kvm install adds it to its
// helm call and says so on its line; the nitro and confidential installs
// never take it. A value the chart would refuse is refused before anything
// runs. These run the kit's real install with kubectl and helm stubbed. No
// AWS, no network.

// dbWALInstallPre stubs install's helpers: hm records its arguments, one a
// line, to $sd/hm-args.
func dbWALInstallPre(t *testing.T, sd, env string) string {
	t.Helper()
	pre := "sd=" + shellQuote(sd) + "\nHERE=" + shellQuote(k8sFile(t, "m2-eks")) +
		"\nT1=m2t-t1\nnworkers=3\nALPINE=alpine\nns=aerolvm-system\nrelease=aerolvm\n" + `
gate() { :; }; diag() { :; }; wait_until() { return 0; }
say() { echo "SAY $*"; }
worker_pods() { echo w1 w2; }
chart_dir() { echo /chart; }
tfout() { case "$1" in zones) echo '["us-east-1a","us-east-1b"]' ;; *) echo registry.example ;; esac; }
k() { cat > /dev/null 2>&1 || true; }
kms_env() { echo x; }
hm() { printf '%s\n' "$@" > "$sd/hm-args"; }`
	if env != "" {
		pre = "export " + env + "\n" + pre
	}
	return pre
}

func TestM2EKSDBWALLimitKnob(t *testing.T) {
	const set = "--set-string\nworker.database.walSizeLimit=0\n"
	for _, tc := range []struct {
		name, env, phase string
		on               bool
	}{
		{name: "off", phase: "kvm"},
		{name: "kvm", env: "M2E_DB_WAL_LIMIT=0", phase: "kvm", on: true},
		{name: "nitro never takes it", env: "M2E_DB_WAL_LIMIT=0", phase: "nitro"},
		{name: "confidential never takes it", env: "M2E_DB_WAL_LIMIT=0", phase: "confidential"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd := t.TempDir()
			for _, be := range []string{"kvm", "nitro"} {
				mustWrite(t, filepath.Join(sd, "machine-"+be), "4 16 14075\n")
			}
			out, code := m2eFuncs(t, dbWALInstallPre(t, sd, tc.env), []string{"install"}, "install "+tc.phase)
			if code != 0 {
				t.Fatalf("install %s: exit %d\n%s", tc.phase, code, out)
			}
			args := readLog(t, filepath.Join(sd, "hm-args"))
			if !strings.HasPrefix(args, "upgrade\n--install\naerolvm\n/chart\n-n\naerolvm-system\n-f\n") {
				t.Fatalf("helm arguments:\n%s", args)
			}
			if got := strings.Contains(args, set); got != tc.on {
				t.Errorf("helm sets worker.database.walSizeLimit=0: %v, want %v\n%s", got, tc.on, args)
			}
			if got := strings.Contains(out, "worker.database.walSizeLimit=0; workers:"); got != tc.on {
				t.Errorf("the install line names the limit: %v, want %v\n%s", got, tc.on, out)
			}
			if !tc.on || tc.phase != "kvm" {
				return
			}
			// The same helm arguments, rendered: every KVM worker's agent
			// gets the setting, and sandboxd's name for it.
			helm := realHelm(t)
			rest := strings.Split(strings.TrimSuffix(args, "\n"), "\n")[6:]
			rendered, err := exec.Command(helm, append([]string{"template", "aerolvm", filepath.Join(repoRoot(t), "charts", "aerolvm"), "-n", "aerolvm-system"}, rest...)...).CombinedOutput()
			if err != nil {
				t.Fatalf("helm template %v: %v\n%s", rest, err, firstLines(string(rendered), 20))
			}
			if !strings.Contains(string(rendered), `SB_DB_WAL_SIZE_LIMIT, value: "0"`) {
				t.Error("the KVM workers do not get SB_DB_WAL_SIZE_LIMIT=0")
			}
		})
	}
}

// The commented line in values-kvm.yaml stays commented: the kit runs as the
// chart ships unless M2E_DB_WAL_LIMIT is set.
func TestM2EKSKVMValuesLeaveTheWALLimitOff(t *testing.T) {
	raw := readLog(t, k8sFile(t, "m2-eks", "values-kvm.yaml"))
	if !strings.Contains(raw, "\n  # database: { walSizeLimit: 0 }\n") {
		t.Error("values-kvm.yaml lacks the commented walSizeLimit line")
	}
	for _, line := range strings.Split(raw, "\n") {
		if strings.Contains(line, "walSizeLimit") && !strings.HasPrefix(strings.TrimSpace(line), "#") {
			t.Errorf("values-kvm.yaml sets the WAL limit: %q", line)
		}
	}
}

// A value the chart would refuse stops the run before anything runs.
func TestM2EKSDBWALLimitRefused(t *testing.T) {
	root := m2eKit(t)
	// More than 18 digits would pass a bare [0-9]+ but not always sandboxd's
	// int64 (19 nines are past it): every worker would fail to start, and the
	// run would wait 30 minutes.
	for _, v := range []string{"4MB", "-1", "1.5", "zero", "9999999999999999999", "99999999999999999999"} {
		out, code, calls := m2eRun(t, root, nil, []string{"M2E_DB_WAL_LIMIT=" + v}, "m2t-bad", "kvm")
		if code != 2 || !strings.Contains(out, "M2E_DB_WAL_LIMIT is a whole number of bytes") || !strings.Contains(out, "nothing ran") {
			t.Errorf("M2E_DB_WAL_LIMIT=%s: exit %d, want 2 and the refusal:\n%s", v, code, out)
		}
		if calls != "" {
			t.Errorf("M2E_DB_WAL_LIMIT=%s: it called tools:\n%s", v, calls)
		}
	}
}
