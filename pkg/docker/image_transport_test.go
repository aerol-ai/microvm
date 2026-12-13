package docker

import (
	"testing"

	"github.com/aerol-ai/microvm/pkg/models"
)

func TestSplitImageTransport(t *testing.T) {
	for _, tc := range []struct {
		ref, transport, name string
	}{
		{"", "", ""},
		{"alpine", "", "alpine"},
		{"alpine:3.20", "", "alpine:3.20"},
		{" ghcr.io/org/app:1 ", "", "ghcr.io/org/app:1"},
		{"localhost:5000/team/app:1", "", "localhost:5000/team/app:1"},
		{"docker:27-dind", "", "docker:27-dind"},
		{"docker.io/library/dir:1", "", "docker.io/library/dir:1"},
		{"alpine@sha256:0123", "", "alpine@sha256:0123"},
		{"docker://alpine:3.20", RegistryTransport, "alpine:3.20"},
		{"docker:// alpine", RegistryTransport, "alpine"},
		{"docker://aocr.test/cluster/c1/snapshots/app:latest", RegistryTransport, "aocr.test/cluster/c1/snapshots/app:latest"},
		{"docker://docker://alpine", RegistryTransport, "docker://alpine"},
		{"oci-archive:/srv/app.tar", OCIArchiveTransport, "/srv/app.tar"},
		{"oci-archive:app.tar", OCIArchiveTransport, "app.tar"},
		{"oci-archive:/x://y", OCIArchiveTransport, "/x://y"},
		{"oci-archive://srv/app.tar", OCIArchiveTransport, "srv/app.tar"},
		{"oci:/srv/layout:latest", "oci", "/srv/layout:latest"},
		{"dir:/etc", "dir", "/etc"},
		{"docker-archive:/tmp/app.tar", "docker-archive", "/tmp/app.tar"},
		{"docker-daemon:alpine:3.20", "docker-daemon", "alpine:3.20"},
		{"containers-storage:[overlay@/var/lib/containers/storage]alpine", "containers-storage", "[overlay@/var/lib/containers/storage]alpine"},
		// Also valid image names, and read as those by every engine.
		{"containers-storage:alpine", "", "containers-storage:alpine"},
		{"oci:latest", "", "oci:latest"},
		{"tarball:1", "", "tarball:1"},
		{"oci:5000/team/app", "", "oci:5000/team/app"},
		// The Firecracker driver passes oci-archive: through, so it is
		// always the transport.
		{"oci-archive:latest", OCIArchiveTransport, "latest"},
		{"ostree:app@/repo", "ostree", "app@/repo"},
		{"sif:/srv/app.sif", "sif", "/srv/app.sif"},
		{"tarball:/srv/app.tar", "tarball", "/srv/app.tar"},
		{"https://aocr.test/app", "https", "aocr.test/app"},
		{"DOCKER://alpine", "DOCKER", "alpine"},
	} {
		transport, name := SplitImageTransport(tc.ref)
		if transport != tc.transport || name != tc.name {
			t.Errorf("SplitImageTransport(%q) = (%q, %q), want (%q, %q)", tc.ref, transport, name, tc.transport, tc.name)
		}
	}
}

func TestIsRegistryImageRef(t *testing.T) {
	for _, tc := range []struct {
		ref  string
		want bool
	}{
		{"", true},
		{"alpine", true},
		{"docker://ghcr.io/org/app:1", true},
		{"oci:latest", true},
		{"oci-archive:/srv/app.tar", false},
		{"dir:/srv", false},
		{"https://ghcr.io/org/app", false},
		{"DOCKER://alpine", false},
		{"docker://docker://alpine", false},
		{"docker://oci-archive:/srv/app.tar", false},
	} {
		if got := IsRegistryImageRef(tc.ref); got != tc.want {
			t.Errorf("IsRegistryImageRef(%q) = %v, want %v", tc.ref, got, tc.want)
		}
	}
}

// ParseRegistryRepo reads the host the way distribution/reference does, and
// the cluster paths the way the pull credential and the tenant check need.
func TestParseRegistryRepo(t *testing.T) {
	for _, tc := range []struct {
		ref, host, path string
		cluster         bool
		namespace       string
		snapshot        bool
		ok              bool
	}{
		{ref: "", ok: false},
		{ref: "oci-archive:/srv/app.tar", ok: false},
		{ref: "alpine", path: "library/alpine", ok: true},
		{ref: "alpine:3.20", path: "library/alpine", ok: true},
		{ref: "docker.io/alpine", host: "docker.io", path: "library/alpine", ok: true},
		{ref: "python@sha256:0123", path: "library/python", ok: true},
		{ref: "ghcr.io/org/app:1@sha256:0123", host: "ghcr.io", path: "org/app", ok: true},
		{ref: "localhost:5000/team/app:1", host: "localhost:5000", path: "team/app", ok: true},
		{ref: "localhost/team/app", host: "localhost", path: "team/app", ok: true},
		{ref: "AOCR/team/app", host: "AOCR", path: "team/app", ok: true},
		{ref: "docker://aocr.test/team/app", host: "aocr.test", path: "team/app", ok: true},
		// Docker Hub's own user "cluster" is not a cluster path.
		{ref: "cluster/app:1", path: "cluster/app", ok: true},
		{ref: "docker.io/cluster/app", host: "docker.io", path: "cluster/app", ok: true},
		{ref: "ghcr.io/acme/cluster/app", host: "ghcr.io", path: "acme/cluster/app", ok: true},
		{ref: "aocr.test/clusterfoo/bar", host: "aocr.test", path: "clusterfoo/bar", ok: true},
		{ref: "aocr.test/cluster:latest", host: "aocr.test", path: "cluster", cluster: true, ok: true},
		{ref: "aocr.test/cluster/c1:latest", host: "aocr.test", path: "cluster/c1", cluster: true, ok: true},
		{ref: "cluster/c1/_imported/x:1", path: "cluster/c1/_imported/x", cluster: true, ok: true},
		{ref: "aocr.test/cluster/c1/templates/py:latest", host: "aocr.test", path: "cluster/c1/templates/py", cluster: true, ok: true},
		{ref: "aocr.test/cluster/c1/snapshots/app:latest", host: "aocr.test", path: "cluster/c1/snapshots/app", cluster: true, snapshot: true, ok: true},
		{ref: "AOCR/cluster/c1/snapshots/tenant-ab/app:latest", host: "AOCR", path: "cluster/c1/snapshots/tenant-ab/app", cluster: true, namespace: "tenant-ab", snapshot: true, ok: true},
		{ref: "docker://aocr.test:443/cluster/c1/snapshots/tenant-ab/app@sha256:0123", host: "aocr.test:443", path: "cluster/c1/snapshots/tenant-ab/app", cluster: true, namespace: "tenant-ab", snapshot: true, ok: true},
		{ref: "aocr.test/cluster/c1/snapshots/hashed-ab/app", host: "aocr.test", path: "cluster/c1/snapshots/hashed-ab/app", cluster: true, snapshot: true, ok: true},
	} {
		repo, ok := ParseRegistryRepo(tc.ref)
		if ok != tc.ok || repo.Host != tc.host || repo.Path != tc.path || (repo.Cluster != nil) != tc.cluster {
			t.Errorf("ParseRegistryRepo(%q) = (%+v, %v), want host %q path %q cluster %v ok %v", tc.ref, repo, ok, tc.host, tc.path, tc.cluster, tc.ok)
			continue
		}
		if ns, snapshot := repo.SnapshotNamespace(); ns != tc.namespace || snapshot != tc.snapshot {
			t.Errorf("ParseRegistryRepo(%q).SnapshotNamespace() = (%q, %v), want (%q, %v)", tc.ref, ns, snapshot, tc.namespace, tc.snapshot)
		}
	}
}

// The tag is what follows the last ":" after the last "/", once a digest is
// cut off. A port is never a tag, and neither is a digest's "sha256:". The
// digest is what follows the "@", so a name alone and a digest alone, which
// both have no tag, can be told apart.
func TestParseRegistryRepoTag(t *testing.T) {
	const dgst = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for _, tc := range []struct{ ref, path, tag, digest string }{
		{"alpine", "library/alpine", "", ""},
		{"alpine:3.20", "library/alpine", "3.20", ""},
		{"ghcr.io/org/app", "org/app", "", ""},
		{"ghcr.io/org/app:v1", "org/app", "v1", ""},
		{"ghcr.io/org/app@" + dgst, "org/app", "", dgst},
		{"ghcr.io/org/app:v1@" + dgst, "org/app", "v1", dgst},
		{"localhost:5000/app", "app", "", ""},
		{"localhost:5000/app:1", "app", "1", ""},
		{"localhost:5000/app@" + dgst, "app", "", dgst},
		{"docker://ghcr.io/org/app:v1", "org/app", "v1", ""},
		{"docker://ghcr.io/org/app@" + dgst, "org/app", "", dgst},
		{"[::1]:5000/app:1", "app", "1", ""},
		{"ghcr.io/org/app:", "org/app", "", ""},
		{"ghcr.io/org/app@", "org/app", "", ""},
	} {
		repo, ok := ParseRegistryRepo(tc.ref)
		if !ok || repo.Path != tc.path || repo.Tag != tc.tag || repo.Digest != tc.digest {
			t.Errorf("ParseRegistryRepo(%q) = (%+v, %v), want path %q tag %q digest %q", tc.ref, repo, ok, tc.path, tc.tag, tc.digest)
		}
	}
}

// The cluster PAT goes only with a registry pull. A transport that reads
// the host needs none, and skopeo would not read the ref as this registry
// name anyway.
func TestAOCRPullAuthOnlyForTheRegistryTransport(t *testing.T) {
	auth := NewAOCRPullAuth([]string{"aocr.aerol.ai"}, "c1", writePAT(t, "tok"))
	for _, tc := range []struct {
		ref  string
		want bool
	}{
		{"aocr.aerol.ai/cluster/c1/snapshots/s:latest", true},
		{"docker://aocr.aerol.ai/cluster/c1/snapshots/s:latest", true},
		{"oci://aocr.aerol.ai/cluster/c1/snapshots/s:latest", false},
		{"https://aocr.aerol.ai/cluster/c1/snapshots/s:latest", false},
		{"DOCKER://aocr.aerol.ai/cluster/c1/snapshots/s:latest", false},
		{"oci-archive:aocr.aerol.ai/cluster/c1/snapshots/s.tar", false},
		{"docker://", false},
		// The same cluster paths the tenant check counts, by the same reader.
		{"aocr.aerol.ai/cluster/c1:latest", true},
		{"AOCR.AEROL.AI/cluster/c1/snapshots/s:latest", true},
		{"aocr.aerol.ai/clusterfoo/s:latest", false},
		{"cluster/c1/snapshots/s:latest", false},
	} {
		got, err := auth.Resolve(tc.ref)
		if err != nil {
			t.Fatalf("Resolve(%q): %v", tc.ref, err)
		}
		if (got != nil) != tc.want {
			t.Errorf("Resolve(%q) = %+v, want credential %v", tc.ref, got, tc.want)
		}
	}
}

// A cached image is re-checked against its registry for a tenant unless the
// service already authorized it: a cluster path, read by the same reader.
func TestRegistryRefNeedsTenantAuthReadsClusterPaths(t *testing.T) {
	for _, tc := range []struct {
		ref  string
		want bool
	}{
		{"ghcr.io/org/app:1", true},
		{"cluster/app:1", true},
		{"aocr.test/cluster/c1/snapshots/tenant-ab/app:latest", false},
		{"docker://aocr.test/cluster/c1/snapshots/tenant-ab/app:latest", false},
		{"AOCR/cluster/c1/snapshots/app:latest", false},
		{"aocr.test/cluster/c1:latest", false},
		{BuiltImageNamespace + "/abc:latest", false},
		{"", false},
	} {
		if got := registryRefNeedsTenantAuth(models.CreateSandboxRequest{Image: tc.ref}); got != tc.want {
			t.Errorf("registryRefNeedsTenantAuth(%q) = %v, want %v", tc.ref, got, tc.want)
		}
	}
	if registryRefNeedsTenantAuth(models.CreateSandboxRequest{Image: "ghcr.io/org/app:1", ImageDistributionMode: models.ImageDistributionLocalOnly}) {
		t.Error("a local_only create was sent to its registry")
	}
}
