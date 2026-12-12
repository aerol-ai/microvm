package containerd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/containerd/containerd/v2/core/remotes/docker"

	"github.com/aerol-ai/microvm/internal/config"
	dockerpkg "github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
)

func TestFromDaemonConfigLogDirFollowsRunDir(t *testing.T) {
	cases := []struct {
		name       string
		runDir     string
		logDir     string
		wantRunDir string
		wantLogDir string
	}{
		{"both set", "/data/ctd", "/logs/ctd", "/data/ctd", "/logs/ctd"},
		{"logdir empty derives from rundir", "/data/ctd", "", "/data/ctd", "/data/ctd/logs"},
		{"rundir empty uses default and logdir follows it", "", "", config.DefaultContainerdRunDir, config.DefaultContainerdRunDir + "/logs"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := FromDaemonConfig(config.Config{ContainerdRunDir: tc.runDir, ContainerdLogDir: tc.logDir})
			if got.RunDir != tc.wantRunDir {
				t.Fatalf("RunDir = %q, want %q", got.RunDir, tc.wantRunDir)
			}
			if got.LogDir != tc.wantLogDir {
				t.Fatalf("LogDir = %q, want %q", got.LogDir, tc.wantLogDir)
			}
		})
	}
}

func TestRegistryHost(t *testing.T) {
	cases := []struct {
		ref  string
		want string
	}{
		{"nginx", ""},
		{"library/nginx:latest", ""},
		{"docker.io/library/nginx", "docker.io"},
		{"ghcr.io/org/app:v1", "ghcr.io"},
		{"localhost:5000/app", "localhost:5000"},
		{"registry.example.com:443/team/app@sha256:abc", "registry.example.com:443"},
		// The cluster pull credential's reading (distribution/reference's):
		// an upper-case first segment is a host.
		{"AOCR/cluster/c1/snapshots/app:latest", "AOCR"},
		{"LOCALHOST/team/app", "LOCALHOST"},
		{"docker://aocr.test/team/app", "aocr.test"},
		{"oci-archive:/srv/app.tar", ""},
	}
	for _, tc := range cases {
		if got := registryHost(tc.ref); got != tc.want {
			t.Errorf("registryHost(%q) = %q, want %q", tc.ref, got, tc.want)
		}
	}
}

// A pull or push credential goes to the ref's own registry host alone, compared
// without case, and to no host at all when the ref names none. Every ref
// the cluster pull credential is presented for names the host it is
// scoped to here.
func TestRegistryCredsScopedToTheRefHost(t *testing.T) {
	a := &models.RegistryAuth{Server: "AOCR", Username: "c1", Password: "pat"}
	for _, tc := range []struct {
		refHost, host string
		want          bool
	}{
		{"aocr.test", "aocr.test", true},
		{"AOCR", "aocr", true},
		{"aocr.test", "cdn.example.com", false},
		{"", "aocr.test", false},
		{"", "", false},
		// A Docker Hub ref names docker.io (ParseDockerRef adds it to a short
		// name), but containerd sends the pull to DefaultHost's host and asks
		// for that host's credential. Only Docker Hub's own hosts match it.
		{"docker.io", dockerHubPullHost(t), true},
		{"DOCKER.IO", "registry-1.docker.io", true},
		{"index.docker.io", "registry-1.docker.io", true},
		{"docker.io", "docker.io", true},
		{"docker.io", "registry-1.docker.io.evil.test", false},
		{"docker.io", "auth.docker.io", false},
		{"registry-1.docker.io", "registry-1.docker.io", true},
		{"ghcr.io", "registry-1.docker.io", false},
		{"aocr.test", "registry-1.docker.io", false},
	} {
		user, pass, err := scopedRegistryCreds(tc.refHost, a)(tc.host)
		if err != nil || (user != "") != tc.want || (tc.want && pass != "pat") {
			t.Errorf("scopedRegistryCreds(%q)(%q) = (%q, %q, %v), want creds %v", tc.refHost, tc.host, user, pass, err, tc.want)
		}
	}
	pat := filepath.Join(t.TempDir(), "pat")
	if err := os.WriteFile(pat, []byte("tok"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		hosts []string
		ref   string
	}{
		{[]string{"aocr"}, "AOCR/cluster/c1/snapshots/tenant-x/app:latest"},
		{[]string{"localhost"}, "LOCALHOST/cluster/c1/snapshots/tenant-x/app:latest"},
		{[]string{"aocr.aerol.ai"}, "AOCR.AEROL.AI/cluster/c1/snapshots/tenant-x/app:latest"},
	} {
		auth, err := dockerpkg.NewAOCRPullAuth(tc.hosts, "c1", pat).Resolve(tc.ref)
		if err != nil || auth == nil {
			t.Fatalf("Resolve(%q) = %+v, %v", tc.ref, auth, err)
		}
		if h := registryHost(tc.ref); h == "" || !strings.EqualFold(h, auth.Server) {
			t.Errorf("%q: credential for %q scoped to %q", tc.ref, auth.Server, h)
		}
	}
}

func TestNewInitializesPullState(t *testing.T) {
	d := New(Config{PullMaxConcurrent: 3}, nil, nil)
	if d.pullSem == nil {
		t.Fatal("expected pull semaphore when PullMaxConcurrent > 0")
	}
	if cap(d.pullSem) != 3 {
		t.Fatalf("pull semaphore cap = %d, want 3", cap(d.pullSem))
	}
	if d.pullFails == nil {
		t.Fatal("pullFails map not initialized")
	}
	d2 := New(Config{}, nil, nil)
	if d2.pullSem != nil {
		t.Fatal("no semaphore expected when PullMaxConcurrent == 0")
	}
}

// dockerHubPullHost is the host containerd's resolver sends a Docker Hub pull
// to, and so the host its authorizer asks the credential callback about.
func dockerHubPullHost(t *testing.T) string {
	t.Helper()
	host, err := docker.DefaultHost(registryHost("docker.io/library/alpine:latest"))
	if err != nil {
		t.Fatal(err)
	}
	return host
}
