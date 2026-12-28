#!/usr/bin/env bash
# kind-load-image.sh <cluster> <image>: put an image into every node of
# kind cluster <cluster>, so that no pod there pulls it from the internet.
#
# kind load docker-image failed on GitHub's runners for every pulled image
# (#2392's kubernetes job, run 52073728147). Docker's containerd image
# store keeps only the runner's platform of a multi-platform image, while
# its export still names every platform, and kind's import of the export
# then fails. The pod-mode scripts let the node pull the image instead,
# from registries that refuse GitHub's shared addresses: ECR Public
# answered "429 Too Many Requests: Data limit exceeded", and every sandbox
# step failed on ErrImagePull.
#
# So this exports the node's platform only (docker save --platform, from
# Docker 28), loads that archive (kind load image-archive), and checks
# that each node lists the image (crictl inspecti), for up to
# AEROL_KIND_LIST_WAIT seconds (default 30) after the load. If any of
# these fails, it says which and exits 1, and the caller stops. Nothing
# falls back to a pull on the node.
#
# The nodes are kind's own: an HA cluster's load balancer (a haproxy
# container, label io.x-k8s.kind.role=external-load-balancer) is not one,
# as kind load skips it too. An image every node already holds, with the
# ID Docker gives it, is not loaded again (kind load docker-image's own
# check): lab.sh loads its probe image before every probe pod. Docker's
# containerd store gives a pulled image its index's ID, which no node
# shows, so there it loads each time. With AEROL_KIND_PLATFORM set it
# loads each time too: the ID cannot tell which platform a node holds.
#
# Docker pulls an image it does not hold, for the node's platform: up to
# three tries, AEROL_KIND_PULL_WAIT seconds apart (default 5), then three
# times that. Pull Docker's official images from ECR Public with
# scripts/pull-image.sh first: it falls back to mirror.gcr.io.
#
# AEROL_KIND_PLATFORM sets the platform (default linux/<Docker's arch>).
set -euo pipefail

me=kind-load-image.sh
cluster="${1:-}" image="${2:-}"
if [[ $# != 2 || -z "$cluster" || -z "$image" || "$image" == *[[:space:]]* ]]; then
  echo "$me: usage: $me <kind cluster> <image>" >&2
  exit 2
fi
list_wait="${AEROL_KIND_LIST_WAIT:-30}"
if [[ ! "$list_wait" =~ ^(0|[1-9][0-9]{0,3})$ ]]; then
  echo "$me: AEROL_KIND_LIST_WAIT is a number of seconds, not $list_wait" >&2
  exit 2
fi
fail() {
  echo "$me: could not load $image into kind cluster $cluster: $*" >&2
  echo "$me: the node would pull it from the internet instead, so this stops here" >&2
  exit 1
}
# The last lines of a command's output, on one line, for a message.
tail_of() { tail -n 3 <<<"$1" | tr '\n' ' '; }

listed="$(kind get nodes --name "$cluster" 2>/dev/null)" || true
[[ -n "$listed" ]] || fail "kind lists no nodes for it"
nodes=""
for node in $listed; do
  role="$(docker inspect -f '{{index .Config.Labels "io.x-k8s.kind.role"}}' "$node" 2>&1)" ||
    fail "docker inspect cannot read node $node's role: $(tail_of "$role")"
  [[ "$role" == external-load-balancer ]] || nodes+="$node "
done
[[ -n "$nodes" ]] || fail "kind lists only its load balancer, no node"

platform="${AEROL_KIND_PLATFORM:-}"
if [[ -z "$platform" ]]; then
  case "$(docker info --format '{{.Architecture}}' 2>/dev/null)" in
    aarch64 | arm64) platform=linux/arm64 ;;
    x86_64 | amd64) platform=linux/amd64 ;;
    *) fail "Docker's architecture is not amd64 or arm64" ;;
  esac
fi

if id="$(docker image inspect -f '{{.Id}}' "$image" 2>/dev/null)"; then
  missing=""
  if [[ -n "${AEROL_KIND_PLATFORM:-}" ]]; then
    # The ID does not say which platform a node's copy is for. The caller
    # asked for one, so a node holding this ID proves nothing: load it.
    missing="every node (AEROL_KIND_PLATFORM=$platform)"
  else
    for node in $nodes; do
      held="$(docker exec "$node" crictl inspecti -o go-template --template '{{.status.id}}' "$image" 2>/dev/null)" || held=""
      [[ "$held" == "$id" ]] || missing+="$node "
    done
  fi
  if [[ -z "$missing" ]]; then
    echo "$me: $image is already in every node of $cluster (ID $id)" >&2
    exit 0
  fi
else
  wait_s="${AEROL_KIND_PULL_WAIT:-5}"
  for try in 1 2 3; do
    if out="$(docker pull -q --platform "$platform" "$image" 2>&1)"; then
      break
    fi
    [[ "$try" == 3 ]] && fail "docker pull --platform $platform failed 3 times; the last said: $(tail_of "$out")"
    w=$((try == 1 ? wait_s : 3 * wait_s))
    echo "$me: docker pull $image failed (try $try of 3), again in ${w}s: $(tail_of "$out")" >&2
    sleep "$w"
  done
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
archive="$tmp/image.tar"
# Read whole, not piped to grep -q: under pipefail, docker's SIGPIPE when
# grep stops early would read as "no --platform".
save_help="$(docker save --help 2>&1 || true)"
if [[ "$save_help" == *--platform* ]]; then
  out="$(docker save --platform "$platform" -o "$archive" "$image" 2>&1)" ||
    fail "docker save --platform $platform failed: $(tail_of "$out")"
else
  # A Docker from before 28. Its classic image store holds one platform
  # of an image, which kind imports; its containerd store would not.
  out="$(docker save -o "$archive" "$image" 2>&1)" || fail "docker save failed: $(tail_of "$out")"
fi
out="$(kind load image-archive --name "$cluster" "$archive" 2>&1)" ||
  fail "kind load image-archive failed: $(tail_of "$out")"
# Each node's CRI must list the image: the kubelet asks the CRI before it
# would pull. kind load returns once containerd holds the image, and the
# CRI learns of it after that, from containerd's ImageCreate event. One
# loop handles those events in turn, with task exits, and tries a failed
# one again 1s later. So a check made at once can miss an image the node
# holds: the kubernetes job stopped on that in 3 of 34 runs (run
# 52174024174), and in a test 2 of 384 such checks said "no such image"
# while ctr listed it; crictl listed it 0.2s later. So each node gets
# list_wait checks a second apart, and the last one's error is shown.
for node in $nodes; do
  waited=0
  until out="$(docker exec "$node" crictl inspecti -q "$image" 2>&1)"; do
    ((waited < list_wait)) ||
      fail "node $node does not list it ${list_wait}s after the load (crictl inspecti): $(tail_of "$out")"
    sleep 1
    waited=$((waited + 1))
  done
  ((waited == 0)) || echo "$me: node $node listed $image ${waited}s after the load" >&2
done
echo "$me: loaded $image ($platform) into $cluster" >&2
