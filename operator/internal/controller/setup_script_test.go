package controller

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// runSetup runs setupScript the way the setup container does (/bin/sh -c),
// with /etc/sandboxd moved to dir and only the pod's env given. A stand-in
// for init or join follows it, reached only on a first start: it writes
// cluster.env, and joinToken (when set) into sandboxd.env, as a join
// answered without the PAT does (internal/nodejoin/pat.go).
func runSetup(t *testing.T, dir string, podEnv []string, joinToken string) string {
	t.Helper()
	join := `printf 'SB_PAT_TOKEN_SHA256=0f\n' > /etc/sandboxd/cluster.env
`
	if joinToken != "" {
		join = `printf 'SB_PAT_TOKEN=%s\n' "$JOIN_TOKEN" >> /etc/sandboxd/sandboxd.env
` + join
	}
	script := strings.ReplaceAll(setupScript+join, "/etc/sandboxd", dir)
	cmd := exec.Command("/bin/sh", "-c", script)
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "JOIN_TOKEN=" + joinToken}, podEnv...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("setup: %v: %s", err, out)
	}
	return string(out)
}

// patLines are sandboxd.env's SB_PAT_TOKEN lines.
func patLines(t *testing.T, dir string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "sandboxd.env"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "SB_PAT_TOKEN=") {
			out = append(out, line)
		}
	}
	return out
}

// TestSetupScriptKeepsTheJoinedToken runs setup at a pod's first start and
// again after machine restarts: the kubelet runs init containers again,
// and the pod's emptyDir (or a server's volume) still holds the files.
func TestSetupScriptKeepsTheJoinedToken(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	cases := []struct {
		name string
		role string
		// podToken is the pod's own SB_PAT_TOKEN at each start; "" sets none.
		podToken []string
		// joinToken is what the join writes into sandboxd.env at the first
		// start; "" writes none.
		joinToken string
		// want is the one SB_PAT_TOKEN value after each start; "" means no
		// line at all.
		want []string
	}{
		{name: "worker keeps its own token", role: "worker",
			podToken: []string{"", "", "", ""}, joinToken: "worker-own-7c1d",
			want: []string{"worker-own-7c1d", "worker-own-7c1d", "worker-own-7c1d", "worker-own-7c1d"}},
		{name: "gateway keeps its own token", role: "ingress",
			podToken: []string{"", "", "", ""}, joinToken: "gateway-own-91ab",
			want: []string{"gateway-own-91ab", "gateway-own-91ab", "gateway-own-91ab", "gateway-own-91ab"}},
		{name: "server: the pod's token wins, so a rotation lands", role: "server",
			podToken: []string{"admin-v1-55e0", "admin-v1-55e0", "admin-v2-0d3f", "admin-v2-0d3f"},
			want:     []string{"admin-v1-55e0", "admin-v1-55e0", "admin-v2-0d3f", "admin-v2-0d3f"}},
		{name: "a node that never had a token gets none", role: "worker",
			podToken: []string{"", "", ""},
			want:     []string{"", "", ""}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			secrets := []string{tc.joinToken}
			secrets = append(secrets, tc.podToken...)
			for i, pod := range tc.podToken {
				podEnv := []string{"SB_NODE_ROLE=" + tc.role, "SB_NODE_ID=n-1", "SB_JOIN_URL=https://join.example"}
				if pod != "" {
					podEnv = append(podEnv, "SB_PAT_TOKEN="+pod)
				}
				out := runSetup(t, dir, podEnv, tc.joinToken)
				if i > 0 && !strings.Contains(out, "cluster files already here") {
					t.Fatalf("start %d ran the join again: %q", i+1, out)
				}
				for _, s := range secrets {
					if s != "" && strings.Contains(out, s) {
						t.Fatalf("start %d printed a token: %q", i+1, out)
					}
				}
				got := patLines(t, dir)
				switch {
				case tc.want[i] == "" && len(got) != 0:
					t.Fatalf("start %d: SB_PAT_TOKEN lines %q, want none", i+1, got)
				case tc.want[i] != "" && (len(got) != 1 || got[0] != "SB_PAT_TOKEN="+tc.want[i]):
					t.Fatalf("start %d: SB_PAT_TOKEN lines %q, want exactly %q", i+1, got, "SB_PAT_TOKEN="+tc.want[i])
				}
				raw, err := os.ReadFile(filepath.Join(dir, "sandboxd.env"))
				if err != nil {
					t.Fatal(err)
				}
				// The rest is still the pod's own settings, and never a join one.
				if !strings.Contains(string(raw), "SB_NODE_ROLE="+tc.role+"\n") || strings.Contains(string(raw), "SB_JOIN_") {
					t.Fatalf("start %d: sandboxd.env = %q", i+1, raw)
				}
			}
		})
	}
}

// TestSetupScriptCopiesTheDataRing: a remote node's wrapped data ring is
// copied out of its Secret volume owner-only at every start, so sandboxd
// takes it (it refuses a key file with group bits) and a changed Secret
// lands; with no volume, nothing is written.
func TestSetupScriptCopiesTheDataRing(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	src := dataRingDir + "/" + WrappedDataRingKey
	if !strings.Contains(setupScript, src) || !strings.Contains(setupScript, dataRingFile) {
		t.Fatalf("setupScript does not copy %s to %s", src, dataRingFile)
	}
	run := func(t *testing.T, etc, ring string) {
		t.Helper()
		script := strings.ReplaceAll(setupScript+"printf 'x=1\\n' > /etc/sandboxd/cluster.env\n", dataRingDir, ring)
		cmd := exec.Command("/bin/sh", "-c", strings.ReplaceAll(script, "/etc/sandboxd", etc))
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "SB_CLUSTER_ORCHESTRATOR=remote"}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("setup: %v: %s", err, out)
		}
	}
	etc, ring := t.TempDir(), t.TempDir()
	copied := strings.ReplaceAll(dataRingFile, "/etc/sandboxd", etc)
	// The kubelet's mode for a Secret file under fsGroup.
	if err := os.WriteFile(filepath.Join(ring, WrappedDataRingKey), []byte(`{"v":1}`), 0o440); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{`{"v":1}`, `{"v":2}`} {
		if i == 1 {
			// The Secret changed (the kubelet swaps the file); the
			// restart finds the cluster files.
			if err := os.Remove(filepath.Join(ring, WrappedDataRingKey)); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(ring, WrappedDataRingKey), []byte(want), 0o440); err != nil {
				t.Fatal(err)
			}
		}
		run(t, etc, ring)
		raw, err := os.ReadFile(copied)
		if err != nil || string(raw) != want {
			t.Fatalf("start %d: copy = %q, %v", i, raw, err)
		}
		if fi, err := os.Stat(copied); err != nil || fi.Mode().Perm()&0o077 != 0 {
			t.Fatalf("start %d: copy mode = %v, %v", i, fi.Mode(), err)
		}
	}
	// A node with no data ring volume (local, control-only).
	bare := t.TempDir()
	run(t, bare, filepath.Join(t.TempDir(), "none"))
	for _, f := range []string{dataRingFile, labRingFile, vaultTokenFile, vaultCAFile} {
		if _, err := os.Stat(strings.ReplaceAll(f, "/etc/sandboxd", bare)); !os.IsNotExist(err) {
			t.Fatalf("a node with no data ring volume got %s: %v", f, err)
		}
	}
	// A Vault token next to the wrapped ring, and a lab's plain ring: each
	// copied owner-only to the file sandboxd reads (review P2-3, P3-4).
	for key, file := range map[string]string{nodeVaultTokenKey: vaultTokenFile, DataRingKey: labRingFile, nodeVaultCAKey: vaultCAFile} {
		etc, ring := t.TempDir(), t.TempDir()
		if err := os.WriteFile(filepath.Join(ring, key), []byte("secret-"+key), 0o440); err != nil {
			t.Fatal(err)
		}
		run(t, etc, ring)
		got := strings.ReplaceAll(file, "/etc/sandboxd", etc)
		raw, err := os.ReadFile(got)
		if err != nil || string(raw) != "secret-"+key {
			t.Fatalf("%s: copy = %q, %v", key, raw, err)
		}
		if fi, err := os.Stat(got); err != nil || fi.Mode().Perm()&0o077 != 0 {
			t.Fatalf("%s: copy mode = %v, %v", key, fi.Mode(), err)
		}
		env, _ := os.ReadFile(filepath.Join(etc, "sandboxd.env"))
		if strings.Contains(string(env), "secret-") {
			t.Fatalf("%s landed in sandboxd.env", key)
		}
	}
}

// TestStampedSetupRunsTheScript: the test above runs what each role's
// setup container runs.
func TestStampedSetupRunsTheScript(t *testing.T) {
	c := testCluster()
	inputs := map[string]StampInput{
		TemplateServer:  {JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("prod-server-0", v1.RoleServer, "", "z-a"), Namespace: testNS, Version: "v0.7.2", PVC: "data-x"},
		TemplateGateway: {JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("prod-gateway-x", v1.RoleGateway, "", "z-a"), Namespace: testNS, Version: "v0.7.2"},
		TemplateWorker:  {JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("prod-general-x", v1.RoleWorker, "general", "z-a"), Namespace: testWorkerNS, Version: "v0.7.2", Pool: &c.Spec.WorkerPools[0]},
	}
	for role, in := range inputs {
		pod, err := Stamp(mustTemplate(t, role), in)
		if err != nil {
			t.Fatalf("%s: %v", role, err)
		}
		i := containerIndex(pod.Spec.InitContainers, SetupContainer)
		if i < 0 {
			t.Fatalf("%s: no setup container", role)
		}
		cmd := pod.Spec.InitContainers[i].Command
		if len(cmd) != 3 || cmd[0] != "/bin/sh" || cmd[1] != "-c" || !strings.HasPrefix(cmd[2], setupScript) {
			t.Fatalf("%s: setup command = %q", role, cmd)
		}
	}
}
