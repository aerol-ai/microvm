package nodeupgrade

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
)

// repoFile reads a file of the repo from this package's folder.
func repoFile(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// shellFunc cuts install.sh's top-level function name out of src, up to
// its closing brace.
func shellFunc(t *testing.T, src, name string) string {
	t.Helper()
	start := strings.Index(src, "\n"+name+"() {\n")
	if start < 0 {
		t.Fatalf("install.sh has no %s()", name)
	}
	body := src[start+1:]
	end := strings.Index(body, "\n}\n")
	if end < 0 {
		t.Fatalf("install.sh's %s() has no end", name)
	}
	return body[:end]
}

var envFileLine = regexp.MustCompile(`(?m)^EnvironmentFile=-?(\S+)$`)

// unitEnvFiles is the base names of a unit's EnvironmentFile= lines, in
// order; vars maps an install.sh variable to its value.
func unitEnvFiles(unit string, vars map[string]string) []string {
	var out []string
	for _, m := range envFileLine.FindAllStringSubmatch(unit, -1) {
		v := m[1]
		if s, ok := vars[v]; ok {
			v = s
		}
		out = append(out, filepath.Base(v))
	}
	return out
}

func baseNames(paths []string) []string {
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = filepath.Base(p)
	}
	return out
}

// NodeEnvFiles must list the env files in the order systemd loads them for
// sandboxd, read from the units and drop-ins the repo writes and the docs
// tell operators to write: the unit's own EnvironmentFile= lines, then its
// drop-ins sorted by file name. A drop-in renamed so that it sorts in
// another place (say 00-local.conf) changes which file wins under systemd;
// this fails until NodeEnvFiles follows. Likewise rootHelperEnvFiles must
// be the root helper's unit's own list, as install.sh writes it.
func TestNodeEnvFilesFollowTheDropIns(t *testing.T) {
	install := repoFile(t, "scripts/install.sh")
	// Every sandboxd unit install.sh writes loads sandboxd.env and nothing
	// else on its own lines; packaging's unit too.
	for _, name := range []string{"write_systemd_unit", "split_sandboxd_unit", "write_local_systemd_unit"} {
		if got := unitEnvFiles(shellFunc(t, install, name), nil); !slices.Equal(got, []string{"sandboxd.env"}) {
			t.Fatalf("install.sh %s loads %v, want [sandboxd.env]", name, got)
		}
	}
	if got := unitEnvFiles(repoFile(t, "packaging/sandboxd.service"), nil); !slices.Equal(got, []string{"sandboxd.env"}) {
		t.Fatalf("packaging/sandboxd.service loads %v", got)
	}

	// Where each drop-in of sandboxd.service that loads an env file is
	// written: by a script, by sandboxd init/join, or by the operator as the
	// docs say.
	dropInName := regexp.MustCompile(`sandboxd\.service\.d/([A-Za-z0-9_.-]+\.conf)`)
	envOf := map[string]string{}
	for _, c := range []struct{ src, dropIn, env string }{
		{"scripts/cluster-join.sh", "cluster.conf", "cluster.env"},
		{"internal/nodejoin/nodejoin.go", "cluster.conf", "cluster.env"},
		{"docs/src/content/docs/getting-started/installer-options.mdx", "local.conf", "local.env"},
		{"setup/runbooks/identity-and-access.md", "local.conf", "local.env"},
	} {
		src := repoFile(t, c.src)
		for _, m := range dropInName.FindAllStringSubmatch(src, -1) {
			if m[1] != c.dropIn {
				t.Fatalf("%s writes the drop-in %s, not %s: systemd may now load its env file in another order", c.src, m[1], c.dropIn)
			}
		}
		if !strings.Contains(src, "sandboxd.service.d/"+c.dropIn) || !strings.Contains(src, "EnvironmentFile=/etc/sandboxd/"+c.env) {
			t.Fatalf("%s no longer has the drop-in %s loading %s", c.src, c.dropIn, c.env)
		}
		envOf[c.dropIn] = c.env
	}
	dropIns := make([]string, 0, len(envOf))
	for d := range envOf {
		dropIns = append(dropIns, d)
	}
	sort.Strings(dropIns) // systemd's order: by file name
	want := []string{"sandboxd.env"}
	for _, d := range dropIns {
		want = append(want, envOf[d])
	}
	if got := baseNames(NodeEnvFiles("/etc/sandboxd/sandboxd.env")); !slices.Equal(got, want) {
		t.Fatalf("NodeEnvFiles = %v, systemd loads %v", got, want)
	}

	// The root helper: its unit's own lines, and no drop-in of its own.
	rootdEnv := regexp.MustCompile(`(?m)^ROOTD_ENV_FILE="([^"]+)"$`).FindStringSubmatch(install)
	if rootdEnv == nil {
		t.Fatal("install.sh sets no ROOTD_ENV_FILE")
	}
	helper := unitEnvFiles(shellFunc(t, install, "rootd_unit"), map[string]string{"$ROOTD_ENV_FILE": rootdEnv[1]})
	if got := baseNames(rootHelperEnvFiles("/etc/sandboxd/sandboxd.env")); !slices.Equal(got, helper) {
		t.Fatalf("rootHelperEnvFiles = %v, aerolvm-rootd.service loads %v", got, helper)
	}
	// A drop-in for the helper, in any of the ways install.sh names one: the
	// folder by name, through privilege_split_dropin, or beside
	// ROOTD_UNIT_FILE.
	helperDropIn := regexp.MustCompile(`aerolvm-rootd\.service\.d|privilege_split_dropin\s+["']?aerolvm-rootd\.service|\$\{?ROOTD_UNIT_FILE\}?\.d`)
	if m := helperDropIn.FindString(install); m != "" {
		t.Fatalf("install.sh writes a drop-in for aerolvm-rootd.service (%s): rootHelperEnvFiles must follow it", m)
	}
	if filepath.Dir(rootdEnv[1]) != "/etc/sandboxd" {
		t.Fatalf("rootd.env is at %s, not beside sandboxd.env", rootdEnv[1])
	}
}
