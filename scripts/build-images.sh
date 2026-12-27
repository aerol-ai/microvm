#!/usr/bin/env bash
# build-images.sh: build the Kubernetes images (plans/kubernetes-v2-
# architecture.md P1) from release binaries, without compiling anything in
# the image.
#
#   scripts/build-images.sh --dist <dir> --version <tag> [--registry <repo>]
#                           [--platforms linux/amd64,linux/arm64] [--push]
#                           [--metadata-dir <dir>] [--images aerolvm,aerolvm-runtime]
#
# --dist holds the release build's files, named as release.yml names them:
# sandboxd_linux_<arch>, toolboxd_linux_<arch>, aerolvm-supervisor_linux_<arch>,
# caddy_linux_<arch>, aerolvm-operator_linux_<arch> and aerolvm-netprobe_linux_<arch>
# (the probe `aerolvm k8s verify --sealed-probe` runs), for each platform. Third-party pins and base images
# come from packaging/images/versions.env. The aerolvm image also takes
# aerolvm-rootd_linux_<arch>, the root helper, with its .manifest and .sig
# when the release signed it (sign-rootd); an unsigned helper ships alone,
# and privilege mode split's supervisor refuses to run it. For amd64 it
# takes nitro-guest-kernel_x86_64.bzImage and .config, the Nitro guest
# kernel (packaging/guest-kernel/build.sh, or the release's guest-kernel
# job), checked in the image build against packaging/guest-kernel/nitro.env:
# required with --push, optional otherwise (an image without it has no
# Nitro guest kernel). The same for nitro-guest_x86_64.eif, the measured
# guest confidential VMs boot (packaging/guest-initrd/build.sh, or the
# release's guest-kernel job), checked against packaging/guest-initrd/nitro.env.
#
# With --push the images go to the registry with an SBOM and SLSA provenance
# attached, and each image's digest is written to <metadata-dir>/<image>.json
# for signing. Without it, one platform is built and loaded into the local
# Docker (a kind cluster, `make k8s-dev`). --images builds only those named
# (single mode needs no aerolvm-edge, so `make k8s-dev` skips the Caddy build).
set -euo pipefail

dist="" version="" registry="ghcr.io/aerol-ai" platforms="" push=0 meta="" images="aerolvm,aerolvm-runtime,aerolvm-edge,aerolvm-operator,aerolvm-netprobe"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dist) dist="$2"; shift 2 ;;
    --version) version="$2"; shift 2 ;;
    --registry) registry="$2"; shift 2 ;;
    --platforms) platforms="$2"; shift 2 ;;
    --push) push=1; shift ;;
    --metadata-dir) meta="$2"; shift 2 ;;
    --images) images="$2"; shift 2 ;;
    *) echo "build-images: unknown flag $1" >&2; exit 2 ;;
  esac
done
[[ -n "$dist" && -n "$version" ]] || { echo "usage: build-images.sh --dist <dir> --version <tag> [--push]" >&2; exit 2; }
root="$(git rev-parse --show-toplevel)"
if [[ -z "$platforms" ]]; then
  if [[ "$push" == 1 ]]; then
    platforms="linux/amd64,linux/arm64"
  else
    case "$(uname -m)" in arm64|aarch64) platforms="linux/arm64" ;; *) platforms="linux/amd64" ;; esac
  fi
fi
if [[ "$push" != 1 && "$platforms" == *,* ]]; then
  echo "build-images: a local build (no --push) loads one platform; got $platforms" >&2
  exit 2
fi

ctx="$(mktemp -d)"
trap 'rm -rf "$ctx"' EXIT
for platform in ${platforms//,/ }; do
  arch="${platform#linux/}"
  mkdir -p "$ctx/$arch"
  bins="sandboxd toolboxd aerolvm-supervisor"
  [[ ",$images," == *,aerolvm-edge,* ]] && bins="$bins caddy"
  [[ ",$images," == *,aerolvm-operator,* ]] && bins="$bins aerolvm-operator"
  [[ ",$images," == *,aerolvm-netprobe,* ]] && bins="$bins aerolvm-netprobe"
  for bin in $bins; do
    src="$dist/${bin}_linux_${arch}"
    [[ -f "$src" ]] || { echo "build-images: missing $src" >&2; exit 1; }
    install -m 0755 "$src" "$ctx/$arch/$bin"
  done
  if [[ ",$images," == *,aerolvm,* ]]; then
    # The root helper under the fixed names the supervisor reads
    # (internal/rootswap), the signature only when there is one.
    src="$dist/aerolvm-rootd_linux_${arch}"
    [[ -f "$src" ]] || { echo "build-images: missing $src" >&2; exit 1; }
    mkdir -p "$ctx/$arch/rootd"
    install -m 0755 "$src" "$ctx/$arch/rootd/aerolvm-rootd"
    if [[ -f "$src.manifest" && -f "$src.sig" ]]; then
      install -m 0644 "$src.manifest" "$ctx/$arch/rootd/aerolvm-rootd.manifest"
      install -m 0644 "$src.sig" "$ctx/$arch/rootd/aerolvm-rootd.sig"
    else
      echo "build-images: $src is not signed; privilege mode split will refuse it" >&2
    fi
    # The Nitro guest kernel, under the names the Dockerfile copies.
    kernel="$dist/nitro-guest-kernel_x86_64"
    if [[ "$arch" == amd64 && -f "$kernel.bzImage" ]]; then
      mkdir -p "$ctx/$arch/nitro-guest-kernel"
      install -m 0644 "$kernel.bzImage" "$ctx/$arch/nitro-guest-kernel/bzImage"
      install -m 0644 "$kernel.config" "$ctx/$arch/nitro-guest-kernel/bzImage.config"
    elif [[ "$arch" == amd64 && "$push" == 1 ]]; then
      echo "build-images: missing $kernel.bzImage: a pushed image must carry the Nitro guest kernel" >&2
      exit 1
    elif [[ "$arch" == amd64 ]]; then
      echo "build-images: no $kernel.bzImage; this image has no Nitro guest kernel (packaging/guest-kernel/build.sh --out $dist makes one)" >&2
    fi
    # The measured guest, under the name the Dockerfile copies.
    eif="$dist/nitro-guest_x86_64.eif"
    if [[ "$arch" == amd64 && -f "$eif" ]]; then
      mkdir -p "$ctx/$arch/nitro-guest-image"
      install -m 0644 "$eif" "$ctx/$arch/nitro-guest-image/nitro-guest.eif"
    elif [[ "$arch" == amd64 && "$push" == 1 ]]; then
      echo "build-images: missing $eif: a pushed image must carry the measured guest" >&2
      exit 1
    elif [[ "$arch" == amd64 ]]; then
      echo "build-images: no $eif; this image has no measured guest for confidential Nitro VMs (packaging/guest-initrd/build.sh makes one)" >&2
    fi
  fi
done

args=(--build-arg "VERSION=$version" --build-arg "REVISION=$(git -C "$root" rev-parse HEAD)")
while IFS='=' read -r key value; do
  [[ -z "$key" || "$key" == \#* ]] && continue
  args+=(--build-arg "$key=$value")
done < <(cat "$root/packaging/images/versions.env"; grep -E '^NITRO_KERNEL_(CONFIG_)?SHA256_X86_64=' "$root/packaging/guest-kernel/nitro.env"
  grep -E '^NITRO_GUEST_EIF_SHA256_X86_64=' "$root/packaging/guest-initrd/nitro.env")
# AEROL_BUILDKIT_SYNTAX, set only by the BYOC lab (integration-tests/
# byoc-lab/lab.sh, through k8s-dev.sh): the Dockerfiles' frontend from a
# mirror, as the BUILDKIT_SYNTAX build arg, so a local build fetches
# nothing from Docker Hub. A pushed image is built with the frontend its
# Dockerfile names, so a release never runs a frontend the Dockerfile does
# not.
if [[ -n "${AEROL_BUILDKIT_SYNTAX:-}" ]]; then
  [[ "$push" != 1 ]] || { echo "build-images: AEROL_BUILDKIT_SYNTAX is for local builds; a pushed image uses its Dockerfile's own frontend" >&2; exit 2; }
  args+=(--build-arg "BUILDKIT_SYNTAX=$AEROL_BUILDKIT_SYNTAX")
fi

for image in ${images//,/ }; do
  case "$image" in aerolvm|aerolvm-runtime|aerolvm-edge|aerolvm-operator|aerolvm-netprobe) ;; *) echo "build-images: unknown image $image" >&2; exit 2 ;; esac
  file="$root/packaging/images/${image#aerolvm-}.Dockerfile"
  [[ "$image" == aerolvm ]] && file="$root/packaging/images/aerolvm.Dockerfile"
  out=(--load)
  if [[ "$push" == 1 ]]; then
    [[ -n "$meta" ]] || { echo "build-images: --push needs --metadata-dir" >&2; exit 2; }
    mkdir -p "$meta"
    out=(--push --sbom=true --provenance=mode=max --metadata-file "$meta/$image.json")
  fi
  echo "build-images: $registry/$image:$version for $platforms" >&2
  docker buildx build --platform "$platforms" "${args[@]}" -f "$file" \
    -t "$registry/$image:$version" "${out[@]}" "$ctx"
done
