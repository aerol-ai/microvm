package daemon

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"gopkg.in/yaml.v3"
)

const (
	caddyAdminDir    = "/run/aerolvm-caddy"
	caddyAdminSocket = caddyAdminDir + "/admin.sock"
	// caddyAdminProbe is the agent's wait (aerolvm.caddyAdminUp).
	caddyAdminProbe = `perl -MIO::Socket::UNIX -e 'IO::Socket::UNIX->new(Peer => shift) or exit 1' ` + caddyAdminSocket + ` 2>/dev/null`
	// caddyAdminBefore is the admin address the edge's Caddyfile named
	// before the socket: where a pod an older chart made keeps it.
	caddyAdminBefore = "localhost:2019"
)

// containerEnv is a container's env, by name.
func containerEnv(c map[string]any) map[string]string {
	out := map[string]string{}
	env, _ := c["env"].([]any)
	for _, e := range env {
		if kv, _ := e.(map[string]any); kv != nil {
			out[fmt.Sprint(kv["name"])] = fmt.Sprint(kv["value"])
		}
	}
	return out
}

// caddyEnvPlaceholder is a Caddyfile env placeholder: {$NAME} or {$NAME:default}.
var caddyEnvPlaceholder = regexp.MustCompile(`\{\$([A-Za-z0-9_]+)(?::([^}]*))?\}`)

// caddyAdminFor is the admin address Caddy takes from the Caddyfile's
// global admin line with env as its environment: Caddy replaces {$NAME}
// and {$NAME:default} when it reads the Caddyfile.
func caddyAdminFor(t *testing.T, caddyfile string, env map[string]string) string {
	t.Helper()
	line := regexp.MustCompile(`(?m)^\tadmin (\S+)$`).FindStringSubmatch(caddyfile)
	if line == nil {
		t.Fatalf("the edge's Caddyfile has no admin line:\n%s", caddyfile)
	}
	return caddyEnvPlaceholder.ReplaceAllStringFunc(line[1], func(m string) string {
		p := caddyEnvPlaceholder.FindStringSubmatch(m)
		if v, ok := env[p[1]]; ok && v != "" {
			return v
		}
		return p[2]
	})
}

// The edge's Caddyfile is one ConfigMap, and the kubelet writes a new one
// into pods that are already running. An upgrade never makes those pods
// again (single mode's StatefulSet updates OnDelete; in cluster mode the
// operator swaps images in place), so a pod an older chart made has no
// socket folder and no AEROL_CADDY_ADMIN. Its Caddy must keep the address
// it had, or it fails to start at its next restart. So the Caddyfile never
// names the socket itself: only the new pod spec moves Caddy there.
func TestChartCaddyAdminKeepsOlderPodsOnTCP(t *testing.T) {
	helm := chartHelm(t)
	for name, flags := range map[string][]string{
		"single":  chartEdgeFlags,
		"cluster": slices.Concat(chartClusterFlags, chartEdgeFlags),
	} {
		t.Run(name, func(t *testing.T) {
			out, err := renderChart(helm, flags...)
			if err != nil {
				t.Fatal(err)
			}
			cf := edgeCaddyfile(t, out)
			if strings.Contains(cf, caddyAdminDir) {
				t.Errorf("the Caddyfile names the socket's folder; a pod without it would fail to start:\n%s", cf)
			}
			if got := caddyAdminFor(t, cf, nil); got != caddyAdminBefore {
				t.Errorf("an older pod's Caddy takes admin address %q, want %q, as before", got, caddyAdminBefore)
			}
		})
	}
}

// The agent's wait answers only while a Caddy listens on the socket: a
// socket file with no listener behind it (a killed Caddy leaves it in the
// emptyDir) does not end the wait, so sandboxd never starts before Caddy
// (finding F15). Runs the rendered probe, with perl.
func TestChartCaddyAdminProbeNeedsAListener(t *testing.T) {
	if _, err := exec.LookPath("perl"); err != nil {
		t.Skip("no perl")
	}
	// A short path: a unix socket path is limited to about 100 bytes.
	dir, err := os.MkdirTemp("", "cadm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "admin.sock")
	probe := func() error {
		return exec.Command("sh", "-c", strings.Replace(caddyAdminProbe, caddyAdminSocket, sock, 1)).Run()
	}
	if probe() == nil {
		t.Fatal("the probe passed with no socket")
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	if err := probe(); err != nil {
		t.Fatalf("the probe failed with a listener: %v", err)
	}
	// Close the listener but keep the file, as a killed Caddy does.
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = ln.Close()
	if st, err := os.Stat(sock); err != nil || st.Mode()&os.ModeSocket == 0 {
		t.Fatalf("the stale socket file is gone (%v); the test proves nothing", err)
	}
	if probe() == nil {
		t.Fatal("the probe passed on a socket file with no listener")
	}
}

// caddyPodSpec is the spec of the pod the chart renders for role: "worker"
// (the StatefulSet in single mode, the operator's template in cluster
// mode) or "gateway" (the operator's template).
func caddyPodSpec(t *testing.T, rendered, role string) map[string]any {
	t.Helper()
	if role == "worker" {
		return workerSpec(t, rendered)
	}
	for _, doc := range chartDocs(t, rendered) {
		name, _ := dig(doc, "metadata")["name"].(string)
		body, _ := dig(doc, "data")[role].(string)
		if doc["kind"] != "ConfigMap" || !strings.HasSuffix(name, "-pod-templates") || body == "" {
			continue
		}
		var tmpl map[string]any
		if err := yaml.Unmarshal([]byte(body), &tmpl); err != nil {
			t.Fatal(err)
		}
		return dig(tmpl, "spec")
	}
	t.Fatalf("rendered no %s pod", role)
	return nil
}

// podContainers are a pod spec's init containers and containers, by name.
func podContainers(spec map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, list := range []string{"initContainers", "containers"} {
		cs, _ := spec[list].([]any)
		for _, c := range cs {
			if m, ok := c.(map[string]any); ok {
				out[fmt.Sprint(m["name"])] = m
			}
		}
	}
	return out
}

// edgeCaddyfile is the edge's Caddyfile, from its ConfigMap.
func edgeCaddyfile(t *testing.T, rendered string) string {
	t.Helper()
	for _, doc := range chartDocs(t, rendered) {
		name, _ := dig(doc, "metadata")["name"].(string)
		if cf, ok := dig(doc, "data")["Caddyfile"].(string); ok && doc["kind"] == "ConfigMap" && strings.HasSuffix(name, "-edge") {
			return cf
		}
	}
	t.Fatal("rendered no edge Caddyfile")
	return ""
}

// The edge's Caddy serves its admin API on a unix socket in a volume only
// the edge and the agent mount, and sandboxd is pointed at that socket, on
// every pod with the edge. The socket's folder is closed to everyone but
// Caddy and its group before any sandbox can run where it is mounted: by
// split-folders (root) in privilege mode split, by the root agent itself
// in single. A gateway runs no sandbox; both of its containers that mount
// the folder run as 65532.
func TestChartCaddyAdminSocket(t *testing.T) {
	helm := chartHelm(t)
	split := []string{"--set", "privilegeMode=split"}
	single := []string{"--set", "privilegeMode=single"}
	for _, tc := range []struct {
		name  string
		flags []string
		roles []string
		split bool
	}{
		{name: "single mode, privilege single", flags: slices.Concat(chartEdgeFlags, single), roles: []string{"worker"}},
		{name: "single mode, privilege split", flags: slices.Concat(chartEdgeFlags, split), roles: []string{"worker"}, split: true},
		{name: "cluster mode, privilege single", flags: slices.Concat(chartClusterFlags, chartEdgeFlags, single), roles: []string{"gateway", "worker"}},
		{name: "cluster mode, privilege split", flags: slices.Concat(chartClusterFlags, chartEdgeFlags, split), roles: []string{"gateway", "worker"}, split: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChart(helm, tc.flags...)
			if err != nil {
				t.Fatal(err)
			}
			cf := edgeCaddyfile(t, out)
			for _, role := range tc.roles {
				spec := caddyPodSpec(t, out, role)
				cs := podContainers(spec)
				if _, ok := cs["edge"]; !ok {
					t.Fatalf("the %s pod has no edge", role)
				}

				// The edge's Caddy listens where its own env says.
				if got := caddyAdminFor(t, cf, containerEnv(cs["edge"])); got != "unix/"+caddyAdminSocket+"|0220" {
					t.Errorf("the %s pod's Caddy takes admin address %q, want unix/%s|0220", role, got, caddyAdminSocket)
				}

				// sandboxd reads that socket.
				url := ""
				env, _ := cs["agent"]["env"].([]any)
				for _, e := range env {
					if kv, _ := e.(map[string]any); kv["name"] == "SB_CADDY_ADMIN_URL" {
						url = fmt.Sprint(kv["value"])
					}
				}
				if socket, err := config.CaddyAdminSocket(url); err != nil || socket != caddyAdminSocket {
					t.Errorf("the %s agent's SB_CADDY_ADMIN_URL %q reads as %q (%v), want %s", role, url, socket, err, caddyAdminSocket)
				}

				// One emptyDir, mounted by the edge and the agent alone (and
				// split-folders, which sets it up).
				vol := false
				vs, _ := spec["volumes"].([]any)
				for _, v := range vs {
					if m, _ := v.(map[string]any); m["name"] == "caddy-admin" {
						_, vol = m["emptyDir"]
					}
				}
				if !vol {
					t.Errorf("the %s pod has no caddy-admin emptyDir", role)
				}
				var mounted []string
				for name, c := range cs {
					ms, _ := c["volumeMounts"].([]any)
					for _, mt := range ms {
						if m, _ := mt.(map[string]any); m["name"] == "caddy-admin" {
							mounted = append(mounted, name)
							if m["mountPath"] != caddyAdminDir {
								t.Errorf("%s mounts caddy-admin at %v", name, m["mountPath"])
							}
							// The split agent only connects, read only: root
							// (split-folders) set the folder. Everywhere
							// else the mount is writable: Caddy makes its
							// socket there, and the root single agent sets
							// the folder.
							ro, _ := m["readOnly"].(bool)
							if wantRO := name == "agent" && tc.split && role == "worker"; ro != wantRO {
								t.Errorf("the %s pod's %s mounts caddy-admin read only = %v, want %v", role, name, ro, wantRO)
							}
						}
					}
				}
				slices.Sort(mounted)
				want := []string{"agent", "edge"}
				if tc.split && role == "worker" {
					want = []string{"agent", "edge", "split-folders"}
				}
				if !slices.Equal(mounted, want) {
					t.Errorf("the %s pod mounts caddy-admin in %v, want %v", role, mounted, want)
				}

				// The agent waits until Caddy answers on the socket, not for
				// a port, nor for a socket file a killed Caddy left behind.
				args := fmt.Sprint(cs["agent"]["args"])
				if !strings.Contains(args, caddyAdminProbe+" && break") || strings.Contains(args, "2019") || strings.Contains(args, "[ -S "+caddyAdminSocket) {
					t.Errorf("the %s agent does not wait for Caddy on the admin socket:\n%s", role, args)
				}

				if role != "worker" {
					continue
				}
				closeDir := []string{"chown 65532:65532 " + caddyAdminDir, "chmod 0750 " + caddyAdminDir}
				script := args
				if tc.split {
					closeDir = []string{"chown 0:0 " + caddyAdminDir, "chmod 0750 " + caddyAdminDir, "chown 65532:65532 " + caddyAdminDir}
					script = fmt.Sprint(cs["split-folders"]["args"])
				} else if exec := strings.Index(script, "exec sandboxd"); exec >= 0 {
					script = script[:exec]
				}
				at := 0
				for _, line := range closeDir {
					i := strings.Index(script[at:], line+"\n")
					if i < 0 {
						t.Fatalf("the worker does not run %q (in order, before sandboxd starts):\n%s", line, script)
					}
					at += i + len(line)
				}
			}
		})
	}
}

// Without the edge nothing of this is rendered.
func TestChartCaddyAdminSocketOnlyWithTheEdge(t *testing.T) {
	helm := chartHelm(t)
	for name, flags := range map[string][]string{"single": nil, "cluster": chartClusterFlags} {
		t.Run(name, func(t *testing.T) {
			out, err := renderChart(helm, flags...)
			if err != nil {
				t.Fatal(err)
			}
			for _, word := range []string{"caddy-admin", caddyAdminDir, "SB_CADDY_ADMIN_URL"} {
				if strings.Contains(out, word) {
					t.Errorf("a render without the edge has %q", word)
				}
			}
		})
	}
}

// The edge runs as 65532:65532 in every pod, which is the socket's owner
// and group, and the group the agent image puts the split agent in.
func TestChartEdgeRunsAsTheAdminSocketsGroup(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "packaging", "images", "edge.Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "\nUSER 65532:65532\n") {
		t.Fatal("the edge image no longer runs as 65532:65532")
	}
	helm := chartHelm(t)
	for _, tc := range []struct {
		name  string
		flags []string
		role  string
	}{
		{name: "worker", flags: slices.Concat(chartEdgeFlags, []string{"--set", "privilegeMode=split"}), role: "worker"},
		{name: "gateway", flags: slices.Concat(chartClusterFlags, chartEdgeFlags), role: "gateway"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChart(helm, tc.flags...)
			if err != nil {
				t.Fatal(err)
			}
			spec := caddyPodSpec(t, out, tc.role)
			sc := podContainers(spec)["edge"]["securityContext"].(map[string]any)
			pod := dig(spec, "securityContext")
			uid, gid := sc["runAsUser"], sc["runAsGroup"]
			if uid == nil {
				uid = pod["runAsUser"]
			}
			if gid == nil {
				gid = pod["runAsGroup"]
			}
			if fmt.Sprint(uid) != "65532" || fmt.Sprint(gid) != "65532" {
				t.Fatalf("the %s edge runs as %v:%v, want 65532:65532", tc.role, uid, gid)
			}
		})
	}
}
