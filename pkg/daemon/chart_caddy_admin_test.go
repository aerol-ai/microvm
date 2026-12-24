package daemon

import (
	"fmt"
	"os"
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
)

// podTemplate is the spec of the pod the chart renders for role: "worker"
// (the StatefulSet in single mode, the operator's template in cluster
// mode) or "gateway" (the operator's template).
func podTemplate(t *testing.T, rendered, role string) map[string]any {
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
			listen := regexp.MustCompile(`(?m)^\tadmin (\S+)$`).FindStringSubmatch(cf)
			if listen == nil || listen[1] != "unix/"+caddyAdminSocket+"|0220" {
				t.Fatalf("the edge's admin line is %v, want unix/%s|0220:\n%s", listen, caddyAdminSocket, cf)
			}
			for _, role := range tc.roles {
				spec := podTemplate(t, out, role)
				cs := podContainers(spec)
				if _, ok := cs["edge"]; !ok {
					t.Fatalf("the %s pod has no edge", role)
				}

				// sandboxd reads the socket the Caddyfile names.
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

				// The agent waits for the socket, not a port.
				args := fmt.Sprint(cs["agent"]["args"])
				if !strings.Contains(args, "[ -S "+caddyAdminSocket+" ] && break") || strings.Contains(args, "2019") {
					t.Errorf("the %s agent does not wait for the admin socket:\n%s", role, args)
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
			spec := podTemplate(t, out, tc.role)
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
