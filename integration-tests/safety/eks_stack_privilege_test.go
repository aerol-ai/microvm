package safety

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A stack made with NitroSandboxes and NestedVirtSandboxes Disabled is a
// new install with no value split cannot run with, so the chart's default,
// privilegeMode auto, makes its workers split (T4). A later stack Update
// that turns either option on gives helm Firecracker. auto would keep the
// workers' split, which the chart refuses with Firecracker in a worker pod,
// so the helm upgrade, and with it the stack update, would fail; the stack
// has no privilegeMode parameter to fix it with. The values each option
// adds name single, so the update renders, and new workers run single.
//
// Each case runs the installer with the option on (stub tools), then has a
// real Helm render the chart with every values file the installer gave
// helm, as an upgrade of a cluster whose pod-templates ConfigMap is split.
func TestEKSStackFirecrackerOptionsUpgradeASplitCluster(t *testing.T) {
	helm := realHelm(t)
	script := eksInstallerScript(t, eksStack(t))
	for _, tc := range []struct {
		name, file string
		option     map[string]string
	}{
		{"NitroSandboxes", "/tmp/values-nitro.yaml", nitroOn},
		{"NestedVirtSandboxes", "/tmp/values-nested.yaml", map[string]string{"NESTED_VIRT_SANDBOXES": "Enabled"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := runEKSInstaller(t, script, eksInstallerEnv(), eksChartValues(t), tc.option)
			if run.err != nil {
				t.Fatalf("the installer failed: %v\n%s\n%s", run.err, run.output, run.log)
			}
			upgrade := regexp.MustCompile(`(?m)^helm upgrade --install aerolvm .*$`).FindString(run.log)
			files := regexp.MustCompile(`-f (/tmp/[a-z-]+\.yaml)`).FindAllStringSubmatch(upgrade, -1)
			if len(files) == 0 || files[len(files)-1][1] != tc.file {
				t.Fatalf("helm upgrade is not given %s last:\n%s", tc.file, upgrade)
			}
			dir := t.TempDir()
			args := []string{"template", "aerolvm", chartOnASplitCluster(t), "--namespace", "aerolvm-system", "--is-upgrade"}
			for i, f := range files {
				m := regexp.MustCompile(`(?ms)^---- values ` + regexp.QuoteMeta(f[1]) + `\n(.*?)^---- end$`).FindStringSubmatch(run.log)
				if m == nil {
					t.Fatalf("the run did not log %s", f[1])
				}
				p := filepath.Join(dir, filepath.Base(f[1]))
				if err := os.WriteFile(p, []byte(m[1]), 0o600); err != nil {
					t.Fatal(err)
				}
				args = append(args, "-f", p)
				if i == len(files)-1 && !regexp.MustCompile(`(?m)^privilegeMode: single$`).MatchString(m[1]) {
					t.Errorf("%s does not name privilegeMode: single:\n%s", f[1], m[1])
				}
			}
			out, err := exec.Command(helm, args...).CombinedOutput()
			if err != nil {
				t.Fatalf("a stack update that turns %s on, over a split cluster, does not render: %v\n%s", tc.name, err, out)
			}
			if strings.Contains(string(out), "{ name: SB_PRIVILEGE_MODE, value: split }") {
				t.Errorf("a stack update that turns %s on renders split workers", tc.name)
			}
		})
	}
}

// chartOnASplitCluster is a copy of charts/aerolvm whose privilege-mode
// lookups answer as a cluster-mode install made split would: its namespace
// exists, and its pod-templates ConfigMap's worker template is split.
func chartOnASplitCluster(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "aerolvm")
	if err := os.CopyFS(dir, os.DirFS(filepath.Join(repoRoot(t), "charts", "aerolvm"))); err != nil {
		t.Fatal(err)
	}
	tpl := filepath.Join(dir, "templates", "_privilegemode.tpl")
	raw, err := os.ReadFile(tpl)
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	for call, stand := range map[string]string{
		`lookup "apps/v1" "StatefulSet" .Release.Namespace $name`:                      `dict`,
		`lookup "v1" "ConfigMap" .Release.Namespace (printf "%s-pod-templates" $name)`: `(dict "data" (dict "worker" "env:\n  - { name: SB_PRIVILEGE_MODE, value: split }\n"))`,
		`lookup "v1" "ConfigMap" .Release.Namespace "kube-root-ca.crt"`:                `(dict "kind" "ConfigMap")`,
		`lookup "v1" "Namespace" "" "kube-system"`:                                     `(dict "kind" "Namespace")`,
	} {
		if strings.Count(src, call) != 1 {
			t.Fatalf("_privilegemode.tpl no longer has %s once; update this test", call)
		}
		src = strings.Replace(src, call, stand, 1)
	}
	if err := os.WriteFile(tpl, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}
