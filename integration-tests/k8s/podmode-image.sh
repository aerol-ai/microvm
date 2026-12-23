# podmode-image.sh: the aerolvm image for the pod-mode kind proofs
# (podmode.sh, podmode-warm.sh), sourced, not run. It sets registry and tag
# and loads the image into kind cluster $cluster.
#
# AEROL_PODMODE_IMAGE_TAG=<tag> uses ghcr.io/aerol-ai/aerolvm:<tag> from
# Docker (make k8s-dev builds it). Without it, this builds a small image
# with what pod mode runs and nothing else: sandboxd (in a golang
# container, as scripts/k8s-dev.sh builds it, for its glibc) and toolboxd,
# at the release image's paths. AEROL_PODMODE_GO_IMAGE names the golang
# image (default public.ecr.aws/docker/library/golang:1.26), run for the kind node's platform.
# Needs ROOT and cluster set.
# shellcheck shell=bash
: "${ROOT:?}" "${cluster:?}"
if [[ -n "${AEROL_PODMODE_IMAGE_TAG:-}" ]]; then
  registry=ghcr.io/aerol-ai
  tag="$AEROL_PODMODE_IMAGE_TAG"
  kind load docker-image --name "$cluster" "$registry/aerolvm:$tag" >/dev/null
else
  case "$(docker info --format '{{.Architecture}}')" in
    aarch64 | arm64) arch=arm64 ;;
    x86_64 | amd64) arch=amd64 ;;
    *) echo "podmode-image.sh: unknown Docker architecture" >&2; exit 2 ;;
  esac
  registry=aerolvm.local
  tag="podmode-$(date +%s)"
  dist="$ROOT/dist/podmode"
  mkdir -p "$dist/image" "$dist/go-build"
  echo "== build sandboxd and toolboxd (linux/$arch)"
  (cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -o "$dist/image/toolboxd" ./cmd/toolboxd)
  docker run --rm --platform "linux/$arch" --user "$(id -u):$(id -g)" -e HOME=/tmp -e GOPATH=/tmp/go -e GOMODCACHE=/go/pkg/mod \
    -e GOCACHE=/tmp/go-build -e GOTOOLCHAIN=auto -e CGO_ENABLED=1 \
    -v "$ROOT":/src -v "$(go env GOMODCACHE)":/go/pkg/mod -v "$dist/go-build":/tmp/go-build -v "$dist/image":/out -w /src \
    "${AEROL_PODMODE_GO_IMAGE:-public.ecr.aws/docker/library/golang:1.26}" go build -buildvcs=false -trimpath -o /out/sandboxd ./cmd/sandboxd
  # The release image's base and paths (packaging/images/aerolvm.Dockerfile).
  cat >"$dist/image/Dockerfile" <<'EOF'
FROM public.ecr.aws/docker/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
COPY sandboxd toolboxd /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/sandboxd"]
EOF
  docker build -q -t "$registry/aerolvm:$tag" "$dist/image" >/dev/null
  kind load docker-image --name "$cluster" "$registry/aerolvm:$tag" >/dev/null
fi
