package docker

import (
	"strings"

	"github.com/distribution/reference"
)

// Image transports, as skopeo names them. Only the Firecracker cold boot
// hands an image reference to skopeo; the container engines pull a plain
// reference and refuse anything with a transport in front.
const (
	// RegistryTransport is "docker://<name>": the same registry pull as
	// the plain <name>.
	RegistryTransport = "docker"
	// OCIArchiveTransport is "oci-archive:<file>": a file on the host.
	OCIArchiveTransport = "oci-archive"
)

// pathTransports are skopeo's transports written "<transport>:" with no
// "//". Each names something on the host (a file, a directory, a local
// image store), never a registry.
var pathTransports = []string{
	"containers-storage",
	"dir",
	"docker-archive",
	"docker-daemon",
	"oci",
	OCIArchiveTransport,
	"ostree",
	"sif",
	"tarball",
}

// SplitImageTransport splits an image reference into the transport it
// names and the reference after it. It is the one reading of a transport:
// the cluster pull credential (AOCRPullAuth), the Firecracker driver's
// handoff to skopeo and the service's checks of an image all use it, so no
// two of them can disagree about whether a reference is a registry name.
//
// transport is:
//   - "" for a plain reference ("python:3.12", "ghcr.io/org/app:1",
//     "localhost:5000/app", and "docker:27-dind", the official docker
//     image);
//   - RegistryTransport for "docker://<name>";
//   - the scheme as written for any other "<scheme>://". "DOCKER://" is
//     not the registry transport, as it is not to skopeo;
//   - the transport for one of skopeo's "<transport>:" forms
//     ("oci-archive:/srv/app.tar", "dir:/srv/tree"). Such a form that is
//     also a valid image name ("oci:latest", the image oci at tag latest)
//     is that image, which is how every engine reads it: the Firecracker
//     driver hands skopeo only docker:// and oci-archive: as written, and
//     puts docker:// in front of everything else. oci-archive: is always
//     the transport, since the driver passes it through.
//
// name is the reference after the transport, trimmed.
func SplitImageTransport(ref string) (transport, name string) {
	ref = strings.TrimSpace(ref)
	prefix, rest, ok := strings.Cut(ref, ":")
	if !ok {
		return "", ref
	}
	if after, slashed := strings.CutPrefix(rest, "//"); slashed {
		return prefix, strings.TrimSpace(after)
	}
	for _, t := range pathTransports {
		if prefix != t {
			continue
		}
		if t != OCIArchiveTransport {
			if _, err := reference.ParseNormalizedNamed(ref); err == nil {
				return "", ref
			}
		}
		return t, strings.TrimSpace(rest)
	}
	return "", ref
}

// IsRegistryImageRef reports whether ref is pulled from a registry: a plain
// reference, or one behind RegistryTransport with no other transport inside
// it. Anything else is read off the host, which only a caller with host
// powers may ask for.
func IsRegistryImageRef(ref string) bool {
	transport, name := SplitImageTransport(ref)
	if transport != "" && transport != RegistryTransport {
		return false
	}
	inner, _ := SplitImageTransport(name)
	return inner == ""
}

// RegistryRepo is an image reference read as the registry and repository
// the engines pull it from.
type RegistryRepo struct {
	// Host is the registry host as written ("aocr.aerol.ai", "AOCR",
	// "localhost:5000", "docker.io"), or "" when the reference names none.
	Host string
	// Path is the repository path, with no tag or digest. A Docker Hub
	// name of one segment gets its implicit "library/".
	Path string
	// Tag is the tag as written, or "" when there is none (a name alone,
	// or a digest alone). In "app:1@sha256:..." the tag is "1": the
	// digest is cut off first, so its "sha256:" is never read as a tag.
	Tag string
	// Digest is what follows the "@" as written ("sha256:..."), or "" when
	// there is none. A caller that must tell "no tag" from "a digest alone"
	// reads it: both have an empty Tag.
	Digest string
	// Cluster is Path's segments when the repository is in a cluster's
	// own registry paths, nil otherwise: "cluster" or "cluster/..." on a
	// named registry (what the cluster pull credential is presented for),
	// or "cluster/<id>/<kind>/..." on any. Docker Hub's own two-segment
	// "cluster/<repo>" is a user's repository, not one.
	Cluster []string
}

// ParseRegistryRepo reads ref, plain or behind docker://, as the registry
// host, repository path and tag the engines pull it from. ok is false for
// an empty ref or any other transport (IsRegistryImageRef).
//
// The host is split off the way distribution/reference does it, and so
// Docker, containerd and skopeo: the first segment is a host when it holds
// a "." or ":", is "localhost", or has an upper-case letter. It reads the
// string rather than the full grammar, so a path that grammar rejects
// ("_imported" starts with an underscore) is still read, and a check
// built on it cannot be skipped by a name the parser fails on.
func ParseRegistryRepo(ref string) (RegistryRepo, bool) {
	if !IsRegistryImageRef(ref) {
		return RegistryRepo{}, false
	}
	_, name := SplitImageTransport(ref)
	if name == "" {
		return RegistryRepo{}, false
	}
	host, rest := splitHostRepo(name)
	digest := ""
	if at := strings.IndexByte(rest, '@'); at >= 0 {
		digest = rest[at+1:]
		rest = rest[:at]
	}
	tag := ""
	if colon := strings.LastIndexByte(rest, ':'); colon > strings.LastIndexByte(rest, '/') {
		tag = rest[colon+1:]
		rest = rest[:colon]
	}
	dockerHub := host == "" || host == "docker.io" || host == "index.docker.io"
	if dockerHub && !strings.Contains(rest, "/") {
		rest = "library/" + rest
	}
	repo := RegistryRepo{Host: host, Path: rest, Tag: tag, Digest: digest}
	parts := strings.Split(rest, "/")
	if parts[0] == "cluster" && (!dockerHub || len(parts) >= 3) {
		repo.Cluster = parts
	}
	return repo, true
}

// SnapshotNamespace reports, for a repository in a cluster's snapshot
// registry (cluster/<id>/snapshots/...), the owner namespace it points
// into: "" for the unnamespaced (operator and legacy) path. ok is false for
// any other repository.
func (r RegistryRepo) SnapshotNamespace() (namespace string, ok bool) {
	if len(r.Cluster) < 4 || r.Cluster[2] != "snapshots" {
		return "", false
	}
	if len(r.Cluster) >= 5 && strings.HasPrefix(r.Cluster[3], "tenant-") {
		return r.Cluster[3], true
	}
	return "", true
}
