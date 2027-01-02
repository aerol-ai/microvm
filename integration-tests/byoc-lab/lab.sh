#!/usr/bin/env bash
# lab.sh: the BYOC split on one machine (plans/managed-sandbox-plane.md,
# M1: "the split works with only outbound 443, on one laptop"). Cell A runs
# only the orchestrator (orchestrator.controlOnly). Cell B runs the gateways
# and workers (orchestrator.remote) and reaches A only on port 443, through
# three forwarders (edge.py) that stand in for Aerol's edge. No cloud.
#
#   HELM=<helm 3.8 or later> integration-tests/byoc-lab/lab.sh <state-dir> up check
#   integration-tests/byoc-lab/lab.sh <state-dir> upgrade
#   integration-tests/byoc-lab/lab.sh <state-dir> down
#
#   kind cluster A                     kind Docker network         kind cluster B
#   servers x3, :7443 link  <- NodePort <- byoc-edge-link :443 <- gateways (orchestrator file)
#               :7003 join  <- NodePort <- byoc-edge-join :443 <- setup (the remote join)
#               :21212 API  <- NodePort <- byoc-edge-api  :443 <- B's operator (enrollment token)
#                                                                 workers -> a gateway's link entry
#
# Steps (each prints PASS or FAIL into <state-dir>/lab.txt):
#   up         builds the images (scripts/k8s-dev.sh with AEROL_K8S_BUILD_ONLY),
#              makes both kind clusters and cert-manager in each, installs A,
#              the forwarders, B's firewall (then stops if any node can no
#              longer look up names), an enrollment token on A (role enrollment) as
#              B's enrollment credential, B's own identity provider (Dex,
#              in cell B) and B's identity file naming it, then B, and
#              waits until both cells are Ready; then B's admin makes B's
#              first API token, and up waits until every B node can check
#              it (root_wait: it pins the gateways' root and has its
#              identity file answer), and prints how long that took
#   check      only443, members, create-exec, tokens, failover, drain, previews,
#              abandoned, signin, signin-pending and cli-signin
#   only443    a pod in B reaches A through the forwarders on 443, and none
#              of A's own ports: B's nodes carry a firewall (chain BYOC-LAB,
#              the customer's) that lets out only 443 and DNS, and nothing
#              at all to A. In proxy mode (below) it runs onlyproxy
#   members    A lists every B gateway and worker alive
#   create-exec a sandbox made through a B gateway runs a command
#   tokens     a sandbox token minted through a B gateway runs a command
#              alone; every B gateway pod is deleted at once; the old
#              token still works, a new one mints, and both carry the same
#              key id (the gateways keep their keys in the signer Secret)
#   failover   A's Raft leader pod deleted, then a B gateway pod: a create
#              works after each
#   drain      the worker holding a sandbox is decommissioned through the
#              link; it leaves, a new one serves, and a create works
#   previews   a sandbox's port, exposed through a B gateway, answers at
#              its preview URL on B's edge (the gateways' Caddy, on the
#              lab's domain with a self-signed certificate), fetched by a
#              pod in B from the gateway Service, so the connection
#              reaches a gateway pod's own address as a load balancer's
#              does. A port-forward brings it in on the pod's loopback,
#              which the gateway keeps for itself: that answer is a note
#   abandoned  the worker holding a sandbox with an exposed port is
#              deleted on A (force), its pod still running; a DELETE of
#              the sandbox through a B gateway is run by that gateway and
#              sent to A as its own proposal (the route wall's abandoned
#              delete): 204, the gateway's audit line, then 404; the
#              preview URL goes from 503 (in flux) to 404 with a known
#              body: sandboxd's "not found" or the edge's
#              "Sandbox not found", the worker's AerolNode and pod go,
#              and a new worker serves. It notes how long the sandbox's
#              container still ran after the 204
#   signin     a sign-in change on the console path (#2168): proposed on A
#              with A's admin token, it waits at B's gateways; B's admin
#              approves it at a B gateway; then A's cell holds it as the
#              console's version, B's gateways use it, and a Dex sign-in
#              still works
#   signin-pending
#              a proposal changes nothing while it waits (#2168): a second
#              Dex on B (dex2), proposed on A as a second issuer, passes
#              every check an approval runs, changes neither A's version
#              nor any B node's identity file, and a sign-in through it
#              gets 401 at
#              a B gateway while one through Dex gets 200; then it is
#              withdrawn
#   cli-signin the managed-cell guide's token path with the aerolvm CLI
#              (#2819): a B gateway's discovery offers the guide's
#              sign-in (an issuer with a CLI client); B's admin signs in
#              with B's identity provider, `aerolvm login --token-stdin`
#              at a B gateway takes that sign-in, `aerolvm token create`
#              makes an API token there, and that token alone makes a
#              sandbox that runs a command. The guide's browser or
#              device sign-in cannot be automated: Dex's password grant
#              gives the same ID token. Builds the CLI from this
#              checkout (needs go)
#   upgrade    a second build; A's spec.version raised alone: the cell rolls
#              B's nodes too, B follows with its spec.version still on the
#              old one and rolls nothing back
#   logs       every B pod's and A server's log since this run began, and
#              each B pod's token and routing counters, kept in
#              <state-dir>/evidence/logs: run it before down
#   down       both kind clusters and the forwarders
#
# tokens and previews also run once at each B gateway pod alone, and on a
# wrong answer keep every pod's log in <state-dir>/evidence (see
# "Per-pod evidence" below).
#
# Pod mode (plan Phase 6 item 5, ER20): BYOC_LAB_INSTALL=pod at up installs
# B with install.mode pod (each sandbox a pod of its own, on the runc
# RuntimeClass). Pod mode has no edge, so previews and abandoned print SKIP.
#   podcut     a whole-data-plane cut of BYOC_LAB_CUT seconds (90): S1, a
#              failover.policy=recreate sandbox, holds a pod lease its worker
#              renews only when A's leader answers; S2 has none. A cut past
#              the lease ends S1 (toolboxd, exit 75) and S1 then runs again
#              under its ID, fresh from its image; a cut of a third of the
#              lease or less ends nothing. S2 runs through any cut, its files
#              kept. Never two live pods for S1 at once. BYOC_LAB_CUT_MODE
#              reject (a reset) or drop (a black hole)
#   uncut      takes podcut's cut off B's nodes, if a killed run left it on
#   agentcut   S1's worker's own sandboxd down for BYOC_LAB_AGENT_DOWN seconds
#              (70-90, default 90), past the lease, as on an upgrade or a crash loop (#2249):
#              S1 ends by its lease while the agent is down, then runs again
#              under its ID, fresh, once the agent is back; S2 runs through
#   agentback  puts back the agent image and B's operator, if a killed
#              agentcut left them out
#
# Proxy mode (#2128): BYOC_LAB_EGRESS=proxy at up lets B out only through
# the customer's HTTP CONNECT proxy (proxy.py, container byoc-proxy on the
# kind network, port 3128). B's firewall lets B's nodes out only to it, and
# not to 443 anywhere. B is installed with orchestrator.remote.proxy.url,
# so the gateways' links, the joins and B's operator take it. The API's
# forwarder serves TLS (edge.py with a self-signed certificate for
# byoc-edge-api, which B's operator trusts by caBundleSecret), as
# HTTPS_PROXY covers only https:// URLs. Pod mode works with it too. A
# podcut cuts the proxy as well.
#   onlyproxy  a pod in B reaches the proxy, and neither the forwarders nor
#              A's own ports straight; the proxy tunneled to the link, the
#              join and the API; every connection each forwarder took came
#              from the proxy, none straight from B
#
# The spike's steps (Phase 1 item 0), run on cells that are up:
#   netem      puts BYOC_LAB_NETEM (tc netem arguments, for example
#              "delay 20ms loss 1%") between the cells, on each forwarder;
#              empty takes it off. Each packet crosses a forwarder once each
#              way, so "delay 20ms" adds 40 ms to a round trip
#   latency    BYOC_LAB_SAMPLES (20) creates through a B gateway, each with
#              one exec: p50 and p99 of both, and what A saw meanwhile
#              (capacity pushes, refusals, failovers) and B's "not leader"
#              answers. It passes when no call failed, A took at least 80 %
#              of one push per worker per 5 s, refused none and nothing
#              failed over
#
# Needs Docker, kind, kubectl, curl, python3, htpasswd, perl (for redact)
# and Helm 3.8 or later (HELM), and openssl in proxy mode. It touches only
# what it makes: the kind clusters aerolvm-byoc-a and aerolvm-byoc-b, the
# byoc-edge-* containers, byoc-proxy in proxy mode, and <state-dir>,
# which holds each cluster's own kubeconfig (never ~/.kube/config). Each
# cluster carries the owner id of the state folder that made it: up
# refuses, and down keeps, a cluster another state folder made. up also
# stops when one of the lab's ports (BYOC_LAB_PORT_*) is already taken.
# About 4 CPUs and 8 GiB of Docker's memory, and about 36
# GiB of free disk in Docker: up stops before it builds anything with less
# (BYOC_LAB_DISK_GB), and so does upgrade with less than its own part
# (BYOC_LAB_UPGRADE_DISK_GB; see disk_room). The images
# come from ECR Public, not Docker Hub, but for Dex's, kind's node image
# and the Dockerfiles' frontend: they come from Google's Docker Hub
# mirror, mirror.gcr.io, pinned by digest. The build's debian base must be
# in Docker already (local_base), and the build runs on buildx's docker
# driver, which reads it (buildx_builder).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
usage() { sed -n '2,10p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2; }
# Sourced with a state folder and no step (the offline tests in
# integration-tests/safety), the script defines its functions and its EXIT
# trap and runs no step.
[[ $# -ge 2 ]] || { [[ $# -eq 1 ]] && (return 0 2>/dev/null); } || usage
sd="$1"
shift
mkdir -p "$sd"
sd="$(cd "$sd" && pwd)"
report="$sd/lab.txt"
# When this process began. up keeps its own in <state-dir>/run-start, and
# logs reads it from there, so a logs run on its own keeps every pod's log
# since up, not since logs itself began.
run_start="$(date -u +%FT%TZ)"

A=aerolvm-byoc-a
B=aerolvm-byoc-b
NS=aerolvm-system
# B's worker pods (cluster.workerNamespace, the chart's default), and how
# many its one pool keeps (minWorkers).
WNS=aerolvm-workers
b_workers=2
tag="${BYOC_LAB_VERSION:-v0.0.0-byoc.1}"
tag2="${BYOC_LAB_VERSION2:-v0.0.0-byoc.2}"
helm="${HELM:-helm}"
python_image=public.ecr.aws/docker/library/python:3.12-slim
sandbox_image="${BYOC_LAB_IMAGE:-public.ecr.aws/docker/library/alpine:3.20}"
# How long up waits for every B node to check API tokens (root_wait).
root_wait_max="${BYOC_LAB_ROOT_WAIT:-240}"
port_a="${BYOC_LAB_PORT_A:-31521}"
port_b="${BYOC_LAB_PORT_B:-31522}"
port_edge="${BYOC_LAB_PORT_EDGE:-31523}"
port_vars="${BYOC_LAB_PORT_VARS:-31524}"
port_dex="${BYOC_LAB_PORT_DEX:-31525}"
# A port-forward to one pod, for the per-pod calls (at_pod).
port_pod="${BYOC_LAB_PORT_POD:-31526}"
# The second Dex (dex2), an issuer B's admin never approves (signin-pending).
port_dex2="${BYOC_LAB_PORT_DEX2:-31527}"
# B's own identity provider (dex_up), in a namespace of its own on B. Its
# issuer URL is https, as the identity file requires, but nothing fetches
# it: no node ever reaches Dex (see identity_file).
# kind's node image: kind v0.33.0's own default, from the mirror by its
# digest, or this Docker's copy of the same digest when it has one (kind
# then pulls nothing). Never Docker Hub.
kind_node=kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
dex_image=mirror.gcr.io/dexidp/dex:v2.46.0
dex_digest=sha256:933fcd3f523338c847b88ef84a7145fb2fcb7b9917f08418612afeaaa2001777
DEXNS=byoc-lab-dex
dex_issuer=https://dex.byoc.test/dex
# B's edge domain: a name nothing resolves, reached through a port-forward.
domain=byoc.test
b_pods=10.245.0.0/16
b_services=10.97.0.0/16

die() { echo "lab.sh: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null || die "needs $1 on PATH"; }

# B's install: default (privileged worker pods) or pod. up keeps it in
# <state-dir>/install-mode, so a later run's steps go by the cell that is
# up, not by this run's environment.
install_mode="${BYOC_LAB_INSTALL:-default}"
case "$install_mode" in default | pod) ;; *) die "BYOC_LAB_INSTALL is default or pod, got $install_mode" ;; esac
# B's way out: direct (B's firewall lets out TCP 443) or proxy (only the
# customer's proxy, #2128). up keeps it in <state-dir>/egress-mode, as it
# keeps the install mode.
egress_mode="${BYOC_LAB_EGRESS:-direct}"
case "$egress_mode" in direct | proxy) ;; *) die "BYOC_LAB_EGRESS is direct or proxy, got $egress_mode" ;; esac
# Here, not at root_wait: "4m" would stop up in bash's arithmetic, after
# both cells were made.
[[ "$root_wait_max" =~ ^[1-9][0-9]*$ ]] || die "BYOC_LAB_ROOT_WAIT is a whole number of seconds, got $root_wait_max"
# The free disk Docker must have, in GiB, before up and upgrade build
# (disk_room); 0 skips the check. up's 36 is the lab's peak from a clean
# start, about 26 GiB, plus the 8 GiB a gate runner keeps free, plus a
# little room. The peak comes in upgrade: its second build, loaded into
# every kind node. upgrade's own need is its part of that peak, about
# 12 GiB (its second images, in Docker and in every kind node), plus the
# same 8 and room: a lab that has been up a while may have less than it
# had at up.
disk_up_gb="${BYOC_LAB_DISK_GB:-36}"
disk_upgrade_gb="${BYOC_LAB_UPGRADE_DISK_GB:-22}"
[[ "$disk_up_gb" =~ ^(0|[1-9][0-9]*)$ ]] || die "BYOC_LAB_DISK_GB is a whole number of GiB, got $disk_up_gb"
[[ "$disk_upgrade_gb" =~ ^(0|[1-9][0-9]*)$ ]] || die "BYOC_LAB_UPGRADE_DISK_GB is a whole number of GiB, got $disk_upgrade_gb"
b_mode() { cat "$sd/install-mode" 2>/dev/null || echo default; }
b_egress() { cat "$sd/egress-mode" 2>/dev/null || echo direct; }
# The customer's proxy in proxy mode (proxy.py): its container and port.
proxy_name=byoc-proxy
proxy_port=3128
# B's sandbox pods in pod mode (podMode.sandboxNamespace, the chart's default).
SNS=aerolvm-sandboxes

ka() { kubectl --kubeconfig "$sd/kubeconfig-$A" --context "kind-$A" "$@"; }
kb() { kubectl --kubeconfig "$sd/kubeconfig-$B" --context "kind-$B" "$@"; }

failed=0
# step <rc> <what> [<evidence>]. Checks set rc and never end in a bare
# failing test: under set -e that would stop the run before its FAIL line.
step() {
  if [[ "$1" == 0 ]]; then
    echo "PASS $2" | tee -a "$report"
  else
    echo "FAIL $2${3:+ | $3}" | tee -a "$report"
    failed=1
  fi
}

# note <text>: a measurement, in the report beside the checks. It passes
# or fails nothing.
note() { echo "NOTE $1" | tee -a "$report"; }

# skip <what>: a step this cell cannot run (pod mode has no edge). It
# passes or fails nothing, and says why.
skip() { echo "SKIP $1" | tee -a "$report"; }

# j <python expression over d>: reads JSON on stdin.
j() { python3 -c 'import json,sys
d = json.load(sys.stdin)
print(eval(sys.argv[1]))' "$1"; }

touch "$sd/pf.pids"
# port_forward <a|b> <log> <kubectl args>: a kubectl port-forward in the
# background, its PID in pf_pid and pf.pids, its output in <log>, which
# is emptied first (a caller that waits for a line in it must not find the
# last call's). kubectl is exec'd in a subshell of its own, so its PID is
# kubectl itself on every bash, from the main shell and from $(...). A
# function put in the background (ka ... &) is instead a bash that waits
# on kubectl: the kill reaches that bash, and kubectl stays on the port,
# where the next up's ports_free stops.
port_forward() {
  local c="$A"
  [[ "$1" == b ]] && c="$B"
  : >"$2"
  (exec kubectl --kubeconfig "$sd/kubeconfig-$c" --context "kind-$c" "${@:3}") >>"$2" 2>&1 &
  pf_pid=$!
  echo "$pf_pid" >>"$sd/pf.pids"
}
# pf_mine <pid>: yes when <pid> is still one of the lab's kubectl
# port-forwards. A port-forward that ended on its own (its pod was
# deleted) leaves its PID behind, and the system may since have given that
# number to another process: never signal one that is not ours.
# shellcheck disable=SC2329 # run by stop_forwards, from the EXIT trap
pf_mine() {
  local cmd
  cmd="$(ps -p "$1" -o command= 2>/dev/null)" || return 1
  [[ " $cmd " == *" port-forward "* ]]
}
# pf_forget <pid>: takes a port-forward that has ended out of pf.pids.
pf_forget() {
  grep -vx "$1" "$sd/pf.pids" >"$sd/pf.pids.new" || true
  mv "$sd/pf.pids.new" "$sd/pf.pids"
}
# shellcheck disable=SC2329 # run by on_exit, the EXIT trap
stop_forwards() {
  local p
  while read -r p; do [[ -n "$p" ]] && pf_mine "$p" && kill "$p" 2>/dev/null || true; done <"$sd/pf.pids"
  : >"$sd/pf.pids"
}
# What this process put on, for its EXIT trap to take off: cut_mine is
# set by cut_on, agent_mine by check_agentcut, podcut_ids by
# check_podcut. Only the process that made them acts on them.
# <state-dir>/cut.on, agentcut.on and podcut-sandboxes are seen by every
# lab.sh on the same state folder, so a logs run in a second terminal must
# not lift a cut, put an agent back, or delete S1 and S2, part way
# through a step. What a killed run left is for lab.sh <state-dir> uncut
# and agentback.
cut_mine=""
agent_mine=""
podcut_ids=""
# A run that stops inside podcut must not leave B cut off from A, nor S1
# and S2 running until down, and one inside agentcut must not leave a
# worker's agent down and B's operator stopped: every later step would
# fail, or count them, for a reason no step names. The cut goes first: a
# delete through a B gateway needs A. The port-forwards go last: the
# delete goes through one, and one it starts must not outlive the run.
# shellcheck disable=SC2329 # run by the EXIT trap
on_exit() {
  local id
  [[ -z "$cut_mine" ]] || cut_off || echo "lab.sh: podcut's cut may still be on: run lab.sh $sd uncut" >&2
  [[ -z "$agent_mine" ]] || agent_back || echo "lab.sh: agentcut's worker agent may still be down: run lab.sh $sd agentback" >&2
  if [[ -n "$podcut_ids" && "${BYOC_LAB_KEEP:-0}" == 1 ]]; then
    echo "lab.sh: kept podcut's sandboxes ($podcut_ids), as BYOC_LAB_KEEP=1 asks; down removes them" >&2
  elif [[ -n "$podcut_ids" ]]; then
    for id in $podcut_ids; do api_max=20 api b DELETE "/sandboxes/$id" >/dev/null 2>&1 || true; done
    rm -f "$sd/podcut-sandboxes"
  fi
  stop_forwards
}
trap on_exit EXIT

# forward <a|b> <svc> <remote port> <local port> [<namespace>]: a
# port-forward from this machine to a Service in $NS (or <namespace>),
# waited for until the port answers HTTP. Only the lab's own client uses
# it: B's pods never reach A this way.
forward() {
  local i
  port_forward "$1" "$sd/pf-$1-$2.log" -n "${5:-$NS}" port-forward "svc/$2" "$4:$3"
  for i in $(seq 1 30); do
    curl -s -o /dev/null --max-time 2 "http://127.0.0.1:$4/ready" && return 0
    sleep 1
  done
  return 1
}

# auth <a|b>: the header file for a call to cell A or to B, made once.
# A's servers take the cell's admin token. B's gateways and workers take it
# only from a tool on the node, never from the network (the route wall),
# and a remote cell's servers make no client token (create_at_gateway). So
# the lab calls B as the customer does: B's admin signs in with B's own
# identity provider (dex_login) and makes the first API token at a B
# gateway, which signs it with the cell's signer Secret.
# printf is a builtin, so no token is on a command line.
auth() {
  local f="$sd/auth-$1" out tok i code=""
  [[ -s "$f" ]] && return 0
  if [[ "$1" == a ]]; then
    (umask 077; printf 'Authorization: Bearer %s\n' "$(ka -n "$NS" get secret aerolvm-admin -o jsonpath='{.data.token}' | base64 -d)" >"$f")
    return 0
  fi
  # The port-forward first: a return after dex_login would leave its ID
  # token (an hour's admin) in auth-dex.
  curl -s -o /dev/null --max-time 2 "http://127.0.0.1:$port_b/ready" || forward b aerolvm-gateways 21212 "$port_b" || return 1
  dex_login || return 1
  # A gateway answers 503 until it can use its signer Secret: try again
  # until a 201.
  for i in $(seq 1 30); do
    out="$(curl -s -w '\n%{http_code}' --max-time 30 -H "@$sd/auth-dex" -H 'Content-Type: application/json' \
      -X POST "http://127.0.0.1:$port_b/v1/tokens" -d '{"name":"byoc-lab-client","role":"admin","team":"*","expires_in":"720h"}' || true)"
    code="${out##*$'\n'}" out="${out%$'\n'*}"
    [[ "$code" == 201 ]] && break
    sleep 2
  done
  rm -f "$sd/auth-dex"
  tok="$(j "d['token']" <<<"$out" 2>/dev/null)" || { echo "lab.sh: no client token from a B gateway ($code): $(cut -c1-200 <<<"$out")" >&2; return 1; }
  (umask 077; printf 'Authorization: Bearer %s\n' "$tok" >"$f.new")
  # The gateways share the signer Secret, so each takes the token at once;
  # wait anyway, in case a gateway is still reading it.
  for i in $(seq 1 30); do
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -H "@$f.new" "http://127.0.0.1:$port_b/v1/cluster/members" || true)"
    [[ "$code" == 200 ]] && break
    sleep 2
  done
  [[ "$code" == 200 ]] || { echo "lab.sh: B never took the client token (last answer $code)" >&2; return 1; }
  mv "$f.new" "$f"
}

# reach <a|b>: prints the local port of A's API or of a B gateway, ready
# for a call: the port-forward made again when it stopped answering (its
# pod was deleted), and the header file made. api and api_code share it.
reach() {
  local port="$port_a" svc=aerolvm-api
  # With the edge on, B's gateway Service carries only 443 and 2220; the
  # gateways' names Service still has the API port.
  [[ "$1" == b ]] && port="$port_b" svc=aerolvm-gateways
  if ! curl -s -o /dev/null --max-time 2 "http://127.0.0.1:$port/ready"; then
    forward "$1" "$svc" 21212 "$port" || return 1
  fi
  auth "$1" || return 1
  echo "$port"
}

# api <a|b> <method> <path> [<body>]: a call to A's API or a B gateway.
# api_max (120) bounds it in seconds: podcut's calls during and after a cut
# must not hold its clock for two minutes each.
api() {
  local port
  port="$(reach "$1")" || return 1
  curl -s --max-time "${api_max:-120}" -H "@$sd/auth-$1" -H 'Content-Type: application/json' -X "$2" "http://127.0.0.1:$port/v1$3" ${4:+-d "$4"}
}

# api_code <a|b> <method> <path>: as api, but prints only the HTTP status
# (000 when no answer came); the body goes to $sd/last-body.
api_code() {
  local port
  port="$(reach "$1")" || { echo 000; return 0; }
  curl -s -o "$sd/last-body" -w '%{http_code}' --max-time 120 -H "@$sd/auth-$1" -X "$2" "http://127.0.0.1:$port/v1$3" || true
}

# local_base: the build's Docker Hub base images (each FROM in
# packaging/images pinned by digest with no registry in its name: the
# debian base) must already be in this Docker, so the build asks Docker Hub
# for none of them. The release Dockerfiles keep Docker Hub, which
# Dependabot follows. One that is missing is pulled from Google's Docker
# Hub mirror by the same digest and tagged with the Dockerfile's name.
# Docker's containerd store then finds it by digest; its older overlay2
# store finds a digest only under the name it was pulled as, so there the
# run stops before the build would pull from Docker Hub.
local_base() {
  local ref name path
  while read -r ref; do
    name="${ref%%@*}"
    [[ "$name" == */* && "${name%%/*}" == *[.:]* ]] && continue # another registry
    docker image inspect "$ref" >/dev/null 2>&1 && continue
    path="${name%%:*}"
    [[ "$path" == */* ]] || path="library/$path"
    if docker pull -q "mirror.gcr.io/$path@${ref#*@}" >/dev/null; then
      docker tag "mirror.gcr.io/$path@${ref#*@}" "$name"
    fi
    docker image inspect "$ref" >/dev/null 2>&1 ||
      die "the build would pull $ref from Docker Hub, and this Docker cannot use the mirror's copy for it: pull that digest once by hand, then run the lab again"
  done < <(sed -n 's/^FROM \([^ ]*@sha256:[0-9a-f]*\).*/\1/p' "$ROOT"/packaging/images/*.Dockerfile | sort -u)
}

# buildx_builder: prints the buildx builder the lab builds with. local_base
# only keeps the build off Docker Hub when the builder reads Docker's own
# image store, as buildx's docker driver does; a docker-container builder
# (after `docker buildx use` of one) cannot see it, and pulls the debian
# base from Docker Hub. So the current builder when its driver is docker,
# else the default builder when its driver is docker, else the run stops.
buildx_builder() {
  local b out
  for b in "${BUILDX_BUILDER:-}" default; do
    out="$(docker buildx inspect ${b:+"$b"} 2>/dev/null || true)"
    if [[ "$(awk '/^Driver:/ {print $2; exit}' <<<"$out")" == docker ]]; then
      awk '/^Name:/ {print $2; exit}' <<<"$out"
      return 0
    fi
  done
  die "buildx's builder is not on the docker driver, and neither is its default builder: the build would pull the debian base from Docker Hub. Run docker buildx use default (or set BUILDX_BUILDER to a docker-driver builder)"
}

# The Dockerfiles' frontend (each starts with "# syntax=docker/dockerfile:1"),
# from the mirror by the digest Docker Hub serves for docker/dockerfile:1,
# so the build fetches nothing from Docker Hub. build-images.sh passes it
# as the BUILDKIT_SYNTAX build arg only when this is set, and never on a
# pushed (release) build; the Dockerfiles stay as they are.
dockerfile_frontend=mirror.gcr.io/docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

build_images() {
  local builder
  echo "lab.sh: building $1" >&2
  builder="$(buildx_builder)" || exit 1
  local_base
  (cd "$ROOT" && BUILDX_BUILDER="$builder" AEROL_BUILDKIT_SYNTAX="$dockerfile_frontend" \
    AEROL_K8S_MODE=cluster AEROL_K8S_EDGE=1 AEROL_K8S_VERSION="$1" AEROL_K8S_BUILD_ONLY=1 \
    AEROL_K8S_GOCACHE="$sd/gocache" scripts/k8s-dev.sh)
}

load_images() {
  kind load docker-image --name "$1" "ghcr.io/aerol-ai/aerolvm:$2" "ghcr.io/aerol-ai/aerolvm-runtime:$2" \
    "ghcr.io/aerol-ai/aerolvm-operator:$2" "ghcr.io/aerol-ai/aerolvm-edge:$2" >/dev/null
}

# check_owner <cluster>: stops the run when that cluster exists and this
# state folder did not make it, or its owner id cannot be read. up runs it
# for both cells before the build, so a refusal costs seconds, not a
# build.
check_owner() {
  local mine theirs
  kind get clusters 2>/dev/null | grep -qx "$1" || return 0
  mine="$(cat "$sd/owner-id" 2>/dev/null || true)"
  theirs="$(owner_of "$1")" ||
    die "could not read the owner id of kind cluster $1 (its API did not answer, for example just after Docker restarted): try again in a minute"
  [[ -n "$mine" && "$theirs" == "$mine" ]] ||
    die "a kind cluster named $1 already exists, and this state folder ($sd${mine:+, owner id $mine}) did not make it: $([[ -n "$theirs" ]] && echo "the state folder with owner id $theirs did (its owner-id file holds it)" || echo "it carries no owner id"). Run down from that state folder, or kind delete cluster --name $1, then up again"
}

# owner_of <cluster>: the owner id its control-plane node carries (label
# byoc-lab-owner, set by make_cluster); empty when it has none. Fails when
# the label cannot be read (the cluster's API does not answer, or its node
# is stopped): an unread id is never taken for "none", which down would
# take as leave to delete another run's cluster. Read with a kubeconfig
# of its own, so a refused cluster never replaces this folder's.
owner_of() {
  local kc="$sd/kubeconfig-$1.owner" id="" ok=0
  if kind get kubeconfig --name "$1" >"$kc" 2>/dev/null &&
    id="$(kubectl --kubeconfig "$kc" --context "kind-$1" --request-timeout=10s get node "$1-control-plane" \
      -o go-template='{{index .metadata.labels "byoc-lab-owner"}}' 2>/dev/null)"; then
    ok=1
  fi
  rm -f "$kc"
  ((ok)) || return 1
  [[ "$id" == "<no value>" ]] && id=""
  echo "$id"
}

# make_cluster <name> <worker nodes> [<pod subnet> <service subnet>]:
# every node in zone z-a. A has no worker node (its one node takes pods);
# B has two, so its two worker pods fit on paper (each node reports the
# whole machine). B's subnets differ from A's, so B's firewall names B's
# own pods and Services by address.
#
# The lab's cluster names are fixed, so a second run with another state
# folder would find the first run's clusters and work on them, and both
# runs would give wrong results without saying so. So the control-plane
# node carries the owner id of the state folder that made it (label
# byoc-lab-owner; the folder keeps it in <state-dir>/owner-id), and an
# existing cluster is used again only by the folder that made it (a
# second up on the same folder).
make_cluster() {
  local i mine
  if kind get clusters 2>/dev/null | grep -qx "$1"; then
    check_owner "$1"
    kind get kubeconfig --name "$1" >"$sd/kubeconfig-$1"
    return 0
  fi
  mine="$(cat "$sd/owner-id" 2>/dev/null || true)"
  if [[ -z "$mine" ]]; then
    mine="$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
    echo "$mine" >"$sd/owner-id"
  fi
  local image="mirror.gcr.io/$kind_node"
  docker image inspect "$kind_node" >/dev/null 2>&1 && image="$kind_node"
  {
    printf 'kind: Cluster\napiVersion: kind.x-k8s.io/v1alpha4\n'
    [[ -z "${3:-}" ]] || printf 'networking: { podSubnet: "%s", serviceSubnet: "%s" }\n' "$3" "$4"
    printf 'nodes:\n'
    printf '  - role: control-plane\n    image: %s\n    labels: { topology.kubernetes.io/zone: z-a, byoc-lab-owner: "%s" }\n' "$image" "$mine"
    for ((i = 0; i < $2; i++)); do printf '  - role: worker\n    image: %s\n    labels: { topology.kubernetes.io/zone: z-a }\n' "$image"; done
  } >"$sd/kind-$1.yaml"
  kind create cluster --name "$1" --kubeconfig "$sd/kubeconfig-$1" --config "$sd/kind-$1.yaml"
}

# cert_manager <a|b>: the operator's webhook certificate needs it. The pin
# is scripts/k8s-dev.sh's.
cert_manager() {
  local k="k$1" v sum
  v="$(sed -n 's/^cert_manager_version="\(.*\)"$/\1/p' "$ROOT/scripts/k8s-dev.sh")"
  sum="$(sed -n 's/^cert_manager_sha256="\(.*\)"$/\1/p' "$ROOT/scripts/k8s-dev.sh")"
  if [[ ! -s "$sd/cert-manager.yaml" ]]; then
    curl -fsSL --retry 5 --connect-timeout 10 -o "$sd/cert-manager.yaml" \
      "https://github.com/cert-manager/cert-manager/releases/download/$v/cert-manager.yaml"
  fi
  echo "$sum  $sd/cert-manager.yaml" | shasum -a 256 -c - >/dev/null || die "cert-manager.yaml checksum"
  "$k" apply -f "$sd/cert-manager.yaml" >/dev/null
  "$k" -n cert-manager wait --for=condition=Available deployment --all --timeout=5m >/dev/null
}

# wait_phase <a|b> <seconds>: until the AerolCluster says Ready.
wait_phase() {
  local k="k$1" phase="" end=$((SECONDS + $2))
  while ((SECONDS < end)); do
    phase="$("$k" -n "$NS" get aerolcluster aerolvm -o jsonpath='{.status.phase}' 2>/dev/null || true)"
    [[ "$phase" == Ready ]] && return 0
    sleep 5
  done
  "$k" -n "$NS" get aerolcluster,aerolnodes -o wide >&2 || true
  "$k" -n "$NS" get aerolcluster aerolvm -o jsonpath='{range .status.conditions[*]}{.type}={.status} {.reason}: {.message}{"\n"}{end}' >&2 || true
  echo "lab.sh: cell $1 is ${phase:-unknown}, not Ready" >&2
  return 1
}

helm_install() {
  local k="k$1" c="$A"
  [[ "$1" == b ]] && c="$B"
  "$k" create namespace "$NS" --dry-run=client -o yaml | "$k" apply -f - >/dev/null
  "$k" label namespace "$NS" pod-security.kubernetes.io/enforce=restricted --overwrite >/dev/null
  "$helm" --kubeconfig "$sd/kubeconfig-$c" --kube-context "kind-$c" upgrade --install aerolvm "$ROOT/charts/aerolvm" \
    -n "$NS" -f "$sd/values-$1.yaml" --set image.tag="$tag" --set cluster.version="$tag" --set image.pullPolicy=Never >/dev/null
}

install_a() {
  # identity: B's operator signs in with an API token made on A, and only
  # a node with identity on takes one (the chart refuses controlOnly
  # without it).
  cat >"$sd/values-a.yaml" <<'VALUES'
mode: cluster
privilegeMode: single
identity: { enabled: true }
cluster:
  zones: [z-a]
  servers:
    count: 3
    storage: { size: 1Gi }
    resources: { requests: { cpu: 100m, memory: 256Mi }, limits: { cpu: "1", memory: 1Gi } }
  orchestrator:
    # A's servers hold the control ring alone, as a real cell's do: the
    # lab leaves insecureSharedRing off, since nothing here needs A to
    # hold B's data ring, so the lab runs the real rule.
    controlOnly:
      enabled: true
      linkService: { type: NodePort }
  operator:
    replicas: 1
VALUES
  helm_install a
  # What Aerol's hosting side exposes besides the link (plan Phase 2 item
  # 3): the API and join ports, here as NodePorts behind the forwarders.
  ka -n "$NS" apply -f - >/dev/null <<'YAML'
apiVersion: v1
kind: Service
metadata: { name: byoc-lab-entry }
spec:
  type: NodePort
  selector: { app.kubernetes.io/component: server, aerolvm.io/cluster: aerolvm }
  ports:
    - { name: api, port: 21212, targetPort: 21212 }
    - { name: join, port: 7003, targetPort: 7003 }
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: byoc-lab-entry }
spec:
  podSelector: { matchLabels: { app.kubernetes.io/component: server } }
  policyTypes: [Ingress]
  ingress:
    - ports: [{ protocol: TCP, port: 21212 }, { protocol: TCP, port: 7003 }]
YAML
  wait_phase a 900
}

node_ip() { docker inspect -f '{{.NetworkSettings.Networks.kind.IPAddress}}' "$1"; }

edge_up() {
  local aip name port
  aip="$(node_ip "$A-control-plane")"
  docker image inspect "$python_image" >/dev/null 2>&1 || docker pull -q "$python_image" >/dev/null
  for name in link join api; do
    case "$name" in
      link) port="$(ka -n "$NS" get svc aerolvm-link -o jsonpath='{.spec.ports[0].nodePort}')" ;;
      join) port="$(ka -n "$NS" get svc byoc-lab-entry -o jsonpath='{.spec.ports[?(@.name=="join")].nodePort}')" ;;
      api) port="$(ka -n "$NS" get svc byoc-lab-entry -o jsonpath='{.spec.ports[?(@.name=="api")].nodePort}')" ;;
    esac
    [[ -n "$port" ]] || die "no NodePort for $name on cell A"
    docker rm -f "byoc-edge-$name" >/dev/null 2>&1 || true
    if [[ "$name" == api && "$egress_mode" == proxy ]]; then
      api_tls
      docker create --name byoc-edge-api --network kind -v "$HERE/edge.py:/edge.py:ro" "$python_image" \
        python -u /edge.py 443 "$aip" "$port" /tls/tls.crt /tls/tls.key >/dev/null
      docker cp "$sd/api-tls/." byoc-edge-api:/tls >/dev/null
      docker start byoc-edge-api >/dev/null
      continue
    fi
    docker run -d --name "byoc-edge-$name" --network kind -v "$HERE/edge.py:/edge.py:ro" "$python_image" \
      python -u /edge.py 443 "$aip" "$port" >/dev/null
  done
  [[ "$egress_mode" != proxy ]] || proxy_up
}

# api_tls: in proxy mode the API's forwarder serves TLS, as Aerol's real
# API entry does (edge.py). Its certificate is self-signed, for the name
# byoc-edge-api: the proxy looks that name up on the kind network, and B
# never does. Made again at each up, so it never runs out on a lab kept
# up; B's operator trusts it by caBundleSecret (install_b).
api_tls() {
  mkdir -p "$sd/api-tls"
  (umask 077; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
    -subj /CN=byoc-edge-api -addext subjectAltName=DNS:byoc-edge-api \
    -keyout "$sd/api-tls/tls.key" -out "$sd/api-tls/tls.crt" 2>/dev/null) ||
    die "could not make the API forwarder's certificate (needs openssl req with -addext)"
}

# proxy_up: the customer's HTTP CONNECT proxy (proxy.py) in proxy mode: a
# container on the kind network, like the forwarders, but on B's side of
# A's edge. It tunnels to port 443 alone. Made again at each up, so its
# log holds this run's tunnels only.
proxy_up() {
  docker rm -f "$proxy_name" >/dev/null 2>&1 || true
  docker run -d --name "$proxy_name" --network kind -v "$HERE/proxy.py:/proxy.py:ro" "$python_image" \
    python -u /proxy.py "$proxy_port" >/dev/null
}

# firewall: the customer's firewall, on each of B's kind nodes (every pod's
# traffic leaves through its node). Out of the node (eth0) go only replies,
# B's own nodes, pods and Services, DNS and TCP 443; nothing at all goes to
# A's nodes. In proxy mode the proxy's port takes 443's place: B's nodes
# reach nothing else outside, and not 443 anywhere (IPv6 is shut but for
# DNS). Set before B is installed, so B never had another way to A. Run
# again, it starts the chain over.
#
# DNS is let out by the port it was sent to, not the port it leaves on.
# kind points a node's resolv.conf at Docker's host address and a nat
# OUTPUT rule sends that on to Docker's own DNS at 127.0.0.11, on a high
# port. nat OUTPUT runs before filter OUTPUT, so a plain --dport 53 rule
# never sees port 53: the lookup reached the final REJECT, and the node's
# resolver got EPERM (#2352). Nothing showed until a node had to dial
# by name again: an image pull, or the kubelet or kube-proxy dialing the
# API server after a stall.
firewall() {
  local node aips="" bips="" ip out="-p tcp --dport 443"
  [[ "$egress_mode" != proxy ]] || out="-d $(node_ip "$proxy_name") -p tcp --dport $proxy_port"
  for node in $(kind get nodes --name "$A"); do aips+=" $(node_ip "$node")"; done
  for node in $(kind get nodes --name "$B"); do bips+=" $(node_ip "$node")"; done
  for node in $(kind get nodes --name "$B"); do
    {
      echo 'set -e'
      # kube-proxy rewrites the node's rules all the time: wait for the
      # xtables lock instead of failing on it.
      echo 'iptables() { command iptables -w 30 "$@"; }'
      echo 'ip6tables() { command ip6tables -w 30 "$@"; }'
      echo 'iptables -N BYOC-LAB 2>/dev/null || iptables -F BYOC-LAB'
      echo 'iptables -A BYOC-LAB -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN'
      for ip in $aips; do echo "iptables -A BYOC-LAB -d $ip -j REJECT"; done
      for ip in $bips "$b_pods" "$b_services"; do echo "iptables -A BYOC-LAB -d $ip -j RETURN"; done
      echo 'iptables -A BYOC-LAB -p udp -m conntrack --ctorigdstport 53 -j RETURN'
      echo 'iptables -A BYOC-LAB -p tcp -m conntrack --ctorigdstport 53 -j RETURN'
      echo "iptables -A BYOC-LAB $out -j RETURN"
      echo 'iptables -A BYOC-LAB -j REJECT'
      for c in FORWARD OUTPUT; do
        echo "iptables -C $c -o eth0 -j BYOC-LAB 2>/dev/null || iptables -I $c 1 -o eth0 -j BYOC-LAB"
      done
      # kind's network may have IPv6 too: the same, without B's IPv4
      # ranges. A node with no IPv6 has nothing to close.
      echo 'ip6tables -L >/dev/null 2>&1 || exit 0'
      echo 'ip6tables -N BYOC-LAB 2>/dev/null || ip6tables -F BYOC-LAB'
      echo 'ip6tables -A BYOC-LAB -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN'
      echo 'ip6tables -A BYOC-LAB -p udp -m conntrack --ctorigdstport 53 -j RETURN'
      echo 'ip6tables -A BYOC-LAB -p tcp -m conntrack --ctorigdstport 53 -j RETURN'
      [[ "$egress_mode" == proxy ]] || echo 'ip6tables -A BYOC-LAB -p tcp --dport 443 -j RETURN'
      echo 'ip6tables -A BYOC-LAB -j REJECT'
      for c in FORWARD OUTPUT; do
        echo "ip6tables -C $c -o eth0 -j BYOC-LAB 2>/dev/null || ip6tables -I $c 1 -o eth0 -j BYOC-LAB"
      done
    } | docker exec -i "$node" bash || die "the firewall on $node"
  done
}

# node_dns: every node of both cells must still look up names through
# Docker's DNS once the firewall is on. A broken node resolver stays
# hidden while the kubelet and kube-proxy keep their API connections
# open, and then fails steps far from its cause, so up stops here. Each
# node asks for both control planes' names: a control plane finds its
# own in /etc/hosts, and the other cell's name makes it ask DNS too.
node_dns() {
  local c node
  for c in "$A" "$B"; do
    for node in $(kind get nodes --name "$c"); do
      docker exec "$node" getent hosts "$A-control-plane" "$B-control-plane" >/dev/null ||
        die "ENV: node $node cannot look up $A-control-plane and $B-control-plane through its DNS after the firewall went on; the node's resolver is broken, so later steps would fail for this reason (#2352)"
    done
  done
}

# enroll: B's operator calls the cell with a credential of its own: an API
# token made on A with role enrollment. It may only make worker and gateway
# join tokens, read the members and the rollout, and run node steps on B's
# own nodes; it can never make a server join token.
enroll() {
  local out tok
  kb create namespace "$NS" --dry-run=client -o yaml | kb apply -f - >/dev/null
  kb -n "$NS" get secret byoc-enrollment >/dev/null 2>&1 && return 0
  out="$(api a POST /tokens '{"name":"byoc-lab-enrollment","role":"enrollment","team":"*","expires_in":"720h"}')"
  tok="$(j "d['token']" <<<"$out")" || die "no enrollment token from cell A: $(cut -c1-200 <<<"$out")"
  (umask 077; printf '%s' "$tok" >"$sd/enrollment-token")
  kb -n "$NS" create secret generic byoc-enrollment --from-file=token="$sd/enrollment-token" >/dev/null
  rm -f "$sd/enrollment-token"
}

# dex_up [<name>]: B's own identity provider, as a customer runs one: Dex in
# its own namespace on B, with one user (admin@byoc.test, in the group
# byoc-lab-admins) and one client, byoc-lab, that may use the password
# grant. The password and the client's secret are random, made once per
# state dir, and never on a command line. Dex keeps its signing keys in
# memory and rotates none within 720h, so the key set read here stays
# right while the pod lives. <name> (default dex) names the Deployment,
# its Service and Secret, and the issuer's path: dex2 is a second issuer
# with the same user and client, for signin-pending.
dex_up() {
  local n="${1:-dex}" hash
  if ! docker image inspect -f '{{join .RepoDigests " "}}' "$dex_image" 2>/dev/null | grep -q "$dex_digest"; then
    docker pull -q "${dex_image%:*}@$dex_digest" >/dev/null || die "pulling $dex_image"
    docker tag "${dex_image%:*}@$dex_digest" "$dex_image"
  fi
  "$ROOT/scripts/kind-load-image.sh" "$B" "$dex_image" || die "loading $dex_image into $B"
  if [[ ! -s "$sd/$n-config.yaml" ]]; then
    (
      umask 077
      [[ -s "$sd/dex-password" ]] || python3 -c 'import secrets; print(secrets.token_hex(24))' >"$sd/dex-password"
      [[ -s "$sd/dex-client-secret" ]] || python3 -c 'import secrets; print(secrets.token_hex(24))' >"$sd/dex-client-secret"
      hash="$(htpasswd -inBC 10 admin <"$sd/dex-password" | cut -d: -f2-)"
      [[ "$hash" == \$2* ]] || die "htpasswd made no bcrypt hash"
      cat >"$sd/$n-config.yaml.new" <<DEX
issuer: ${dex_issuer%/dex}/$n
storage: { type: memory }
web: { http: 0.0.0.0:5556 }
signer: { type: local, config: { keysRotationPeriod: 720h } }
expiry: { idTokens: 1h }
oauth2: { passwordConnector: local, skipApprovalScreen: true }
enablePasswordDB: true
staticClients:
  - id: byoc-lab
    name: BYOC lab
    secret: $(<"$sd/dex-client-secret")
    redirectURIs: ["http://127.0.0.1:5555/callback"]
staticPasswords:
  - email: admin@byoc.test
    hash: "$hash"
    username: admin
    userID: byoc-lab-admin
    groups: [byoc-lab-admins]
DEX
      mv "$sd/$n-config.yaml.new" "$sd/$n-config.yaml"
    )
  fi
  kb create namespace "$DEXNS" --dry-run=client -o yaml | kb apply -f - >/dev/null
  kb label namespace "$DEXNS" pod-security.kubernetes.io/enforce=restricted --overwrite >/dev/null
  kb -n "$DEXNS" create secret generic "$n" --from-file=config.yaml="$sd/$n-config.yaml" --dry-run=client -o yaml |
    kb apply -f - >/dev/null
  # The config's hash on the pod: a new config makes a new pod.
  kb -n "$DEXNS" apply -f - >/dev/null <<YAML
apiVersion: apps/v1
kind: Deployment
metadata: { name: $n }
spec:
  replicas: 1
  selector: { matchLabels: { app: $n } }
  template:
    metadata:
      labels: { app: $n }
      annotations: { byoc-lab/config: "$(shasum -a 256 <"$sd/$n-config.yaml" | cut -c1-16)" }
    spec:
      securityContext: { runAsNonRoot: true, runAsUser: 65534, runAsGroup: 65534, seccompProfile: { type: RuntimeDefault } }
      containers:
        - name: dex
          image: $dex_image
          imagePullPolicy: Never
          command: [/usr/local/bin/dex, serve, /etc/dex/config.yaml]
          ports: [{ containerPort: 5556 }]
          readinessProbe: { httpGet: { path: /$n/.well-known/openid-configuration, port: 5556 } }
          securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }
          volumeMounts: [{ name: config, mountPath: /etc/dex, readOnly: true }]
      volumes: [{ name: config, secret: { secretName: $n } }]
---
apiVersion: v1
kind: Service
metadata: { name: $n }
spec:
  selector: { app: $n }
  ports: [{ port: 5556, targetPort: 5556 }]
YAML
  kb -n "$DEXNS" rollout status "deployment/$n" --timeout=5m >/dev/null || die "Dex ($n) on cell B is not ready"
}

# dex_reach [<name>]: a port-forward to that Dex (default dex), made again
# when it stopped answering.
dex_reach() {
  local n="${1:-dex}" p="$port_dex"
  [[ "$n" == dex ]] || p="$port_dex2"
  curl -s -o /dev/null --max-time 2 "http://127.0.0.1:$p/$n/keys" || forward b "$n" 5556 "$p" "$DEXNS"
}

# identity_file <namespace>: B's identity file, in the ConfigMap
# byoc-lab-identity that B's install names (identity.file.existingConfigMap;
# the chart mounts every key of it in /etc/aerolvm/identity). It names Dex
# as the issuer and binds Dex's group byoc-lab-admins to admin. The issuer's
# keys are Dex's key set, read here from the running Dex into the key
# jwks.json (jwks_file): no node fetches the issuer's https URL, so none
# needs to trust a certificate for it, and no B node needs a path to Dex.
# This Helm file is the install's version: B's admin needs Dex to sign in
# before they can approve anything, so it cannot come by the console path.
# A gateway signs it by itself as the first version. Changes after it take
# the console path (check_signin): proposed on A, approved by B's admin at
# a B gateway.
identity_file() {
  dex_reach || die "no port-forward to Dex"
  curl -sf --max-time 30 "http://127.0.0.1:$port_dex/dex/keys" >"$sd/dex-jwks.json" || die "no key set from Dex"
  [[ "$(j "len(d['keys'])" <"$sd/dex-jwks.json")" -gt 0 ]] || die "Dex's key set holds no key"
  cat >"$sd/identity.yaml" <<IDENTITY
version: 1
issuers:
  - name: byoc-lab-dex
    display_name: BYOC lab Dex
    url: $dex_issuer
    jwks_file: /etc/aerolvm/identity/jwks.json
    audiences: [byoc-lab]
    clients: { cli: byoc-lab }
    claims: { username: email }
bindings:
  - issuer: byoc-lab-dex
    group: byoc-lab-admins
    role: admin
    team: "*"
IDENTITY
  kb -n "$1" create configmap byoc-lab-identity --from-file=identity.yaml="$sd/identity.yaml" \
    --from-file=jwks.json="$sd/dex-jwks.json" --dry-run=client -o yaml | kb apply -f - >/dev/null
}

# dex_login [<name>]: an ID token for admin@byoc.test from that Dex's
# password grant (default dex), as the header file auth-<name>. The form is
# a file, so no secret is on a command line.
dex_login() {
  local n="${1:-dex}" p="$port_dex" out tok
  [[ "$n" == dex ]] || p="$port_dex2"
  dex_reach "$n" || { echo "lab.sh: no port-forward to Dex ($n)" >&2; return 1; }
  (umask 077; printf 'grant_type=password&scope=openid+email+profile+groups&client_id=byoc-lab&client_secret=%s&username=admin%%40byoc.test&password=%s' \
    "$(<"$sd/dex-client-secret")" "$(<"$sd/dex-password")" >"$sd/dex-form")
  out="$(curl -s --max-time 30 -d "@$sd/dex-form" "http://127.0.0.1:$p/$n/token" || true)"
  rm -f "$sd/dex-form"
  tok="$(j "d['id_token']" <<<"$out" 2>/dev/null)" || { echo "lab.sh: no ID token from Dex ($n): $(cut -c1-200 <<<"$out")" >&2; return 1; }
  (umask 077; printf 'Authorization: Bearer %s\n' "$tok" >"$sd/auth-$n")
}

install_b() {
  local api join link out api_vals
  api="$(node_ip byoc-edge-api)" join="$(node_ip byoc-edge-join)" link="$(node_ip byoc-edge-link)"
  # identity: B's gateways take B's own sign-ins (identity_file) and the API
  # tokens they make. The worker namespace's copy of the identity file is
  # made once the chart has made that namespace; a worker pod made before
  # it waits for it to mount. machine: the size scripts/k8s-dev.sh
  # uses; a smaller one leaves a worker's runtime container under 1 GiB.
  # extraEgressCIDRs: workers join through the join forwarder, which here
  # has a private address; the chart's worker policy shuts those (as for a
  # customer who reaches Aerol through PrivateLink). In proxy mode they
  # join, and pull images, through the proxy, which has one too.
  # Proxy mode (#2128): B takes the proxy by orchestrator.remote.proxy.url,
  # and its operator calls the API's TLS forwarder by name (api_tls),
  # trusting its certificate by caBundleSecret, not with insecureAPI.
  out="$join"
  api_vals="apiURL: http://$api:443
      insecureAPI: true"
  if [[ "$egress_mode" == proxy ]]; then
    out="$(node_ip "$proxy_name")"
    kb -n "$NS" create secret generic byoc-lab-api-ca --from-file=ca.crt="$sd/api-tls/tls.crt" \
      --dry-run=client -o yaml | kb apply -f - >/dev/null
    api_vals="apiURL: https://byoc-edge-api:443
      caBundleSecret: byoc-lab-api-ca
      proxy: { url: \"http://$out:$proxy_port\" }"
  fi
  # edge: the previews step's. Its certificate comes from a self-signed
  # issuer, as scripts/k8s-dev.sh makes; cert-manager's webhook answers a
  # little after it reports Available.
  # worker.diskFloorRatio 0: every kind node's sandbox volume is the one
  # Docker disk this machine's other clusters and images fill too. With
  # the default 20% floor every create failed "at capacity" on a laptop
  # with 9% of it free. The floor guards a worker's own disk, which this
  # lab does not test.
  # Pod mode (BYOC_LAB_INSTALL=pod) takes neither the edge nor
  # extraEgressCIDRs (the chart refuses both: _podmode.tpl), and needs
  # neither: its worker pod has no egress NetworkPolicy, so it reaches the
  # join forwarder as it is. Its sandboxes are pods on kind's runc
  # RuntimeClass (kind has no gVisor), each worker placing up to its
  # pool's quota, as scripts/k8s-dev.sh's pod-mode cell does.
  local mode_vals pool_vals=""
  if [[ "$install_mode" == pod ]]; then
    printf 'apiVersion: node.k8s.io/v1\nkind: RuntimeClass\nmetadata: {name: runc}\nhandler: runc\n' | kb apply -f - >/dev/null
    # A pod-mode sandbox is a pod, so B's own node pulls its image. In a
    # lab run that pull failed: the node's DNS lookup of the registry got
    # "write: operation not permitted". Load the image, as the lab does
    # Dex's and the probe's, and the pod's IfNotPresent takes it.
    # scripts/kind-load-image.sh pulls it when Docker lacks it and loads
    # only the node's platform: kind load docker-image cannot import a
    # pulled image from Docker 29's containerd image store.
    "$ROOT/scripts/kind-load-image.sh" "$B" "$sandbox_image" || die "loading $sandbox_image into $B"
    mode_vals="install:
  mode: pod
podMode:
  runtimeClasses: { docker: runc, gvisor: null }
  allowRunc: true
  networkPolicyEnforced: true
worker:
  diskFloorRatio: \"0\"
  defaultRuntime: docker
  agent:
    resources: { requests: { cpu: 100m, memory: 256Mi }, limits: { cpu: \"1\", memory: 1Gi } }"
    pool_vals="
      quota: { cpu: 2, memoryGiB: 4 }"
  else
    for _ in $(seq 1 30); do
      printf 'apiVersion: cert-manager.io/v1\nkind: ClusterIssuer\nmetadata: {name: byoc-lab}\nspec: {selfSigned: {}}\n' |
        kb apply -f - >/dev/null 2>&1 && break
      sleep 2
    done
    # extraIngressFrom: the workers take callers from the gateways and
    # servers alone, so previews_per_pod's fetch at the owner worker's
    # 443 from the fetcher pod (fetcher_up) needs its own allow.
    mode_vals="worker: { diskFloorRatio: \"0\" }
networkPolicy:
  extraEgressCIDRs: [\"$out/32\"]
  extraIngressFrom:
    - namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: $NS } }
      podSelector: { matchLabels: { app: byoc-lab-fetch } }
edge:
  enabled: true
  domain: $domain
  certManager: { issuerRef: { name: byoc-lab, kind: ClusterIssuer } }
  service: { type: ClusterIP }"
  fi
  dex_up
  identity_file "$NS"
  cat >"$sd/values-b.yaml" <<VALUES
mode: cluster
privilegeMode: single
identity: { enabled: true, file: { existingConfigMap: byoc-lab-identity } }
$mode_vals
cluster:
  zones: [z-a]
  gateways:
    minReplicas: 2
    resources: { requests: { cpu: 100m, memory: 256Mi }, limits: { cpu: "1", memory: 1Gi } }
    service: { type: ClusterIP }
  workerPools:
    - name: general
      runtimes: [runc]
      machine: { cpu: 4, memoryGiB: 8 }$pool_vals
      minWorkers: $b_workers
      maxWorkers: 3
      headroomPercent: 0
      decommission: { drainWindow: 30s, deadline: 5m }
  orchestrator:
    remote:
      $api_vals
      joinURL: https://$join:443
      endpoints: ["$link:443"]
      enrollmentSecret: byoc-enrollment
      # B's own data ring (Phase 4a): a remote join sends none. The lab
      # has no key store, so the operator makes a plain one.
      insecureDataRing: true
      # No role pins (Phase 4h): the lab has one CA, cell A's own, which
      # signs every role, so B's nodes join with tokens. Only a lab runs
      # a remote cell without pins.
      insecureNoRolePins: true
  operator:
    replicas: 1
VALUES
  helm_install b
  identity_file "$WNS"
  wait_phase b 1200
}

# ports_free: stops the run when another process already listens on one
# of the lab's ports. reach and forward take any HTTP answer on their port
# for their own port-forward, so a stranger there would get the lab's
# calls, and its tokens. A run that lost all its results that way stopped
# at enroll with "Client sent an HTTP request to an HTTPS server".
ports_free() {
  local p who
  for p in "$port_a" "$port_b" "$port_edge" "$port_vars" "$port_dex" "$port_dex2" "$port_pod"; do
    (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null || continue
    who="$(lsof -nP -iTCP:"$p" -sTCP:LISTEN 2>/dev/null | awk 'NR == 2 {print $1 " (pid " $2 ")"}' || true)"
    die "port $p on 127.0.0.1 is already taken${who:+ by $who}: stop it, or set BYOC_LAB_PORT_A, _B, _EDGE, _VARS, _DEX, _DEX2 and _POD to free ports"
  done
}

# disk_image: what disk_room reads Docker's free disk with (ECR Public, as
# the lab's other images).
disk_image=public.ecr.aws/docker/library/alpine:3.20

# disk_room <GiB> <variable> <what>: succeeds when Docker has at least
# <GiB> of free disk, or <GiB> is 0; otherwise prints why <what> cannot
# start, and fails. It reads the free disk inside Docker, with df in a
# container: on macOS Docker's disk is a file of fixed size in a VM, and
# the host's df does not see it fill. Two gate runs that started with too
# little lost their upgrade step and every step after it, about 30
# minutes in, when the runner stopped them under 8 GiB free. A free disk
# it cannot read stops the run too.
disk_room() {
  local free
  (($1)) || return 0
  free="$(docker run --rm "$disk_image" df -Pk / 2>/dev/null | awk 'NR == 2 && $4 ~ /^[0-9]+$/ {print int($4 / 1048576)}' || true)"
  if [[ -z "$free" ]]; then
    echo "could not read Docker's free disk (df in a $disk_image container); $3 needs about $1 GiB. Set $2=0 to skip this check"
    return 1
  fi
  ((free < $1)) || return 0
  echo "Docker has $free GiB of free disk; $3 needs about $1 GiB. Free some space in Docker first, or set $2 to what this machine needs"
  return 1
}

up() {
  local c rc=0 why how
  need docker; need kind; need kubectl; need curl; need python3; need htpasswd; need perl; need "$helm"
  [[ "$egress_mode" != proxy ]] || need openssl
  "$helm" version --template '{{.Version}}' | grep -Eq '^v3\.([89]|[1-9][0-9])\.' || die "needs Helm 3.8 or later (HELM=...)"
  ports_free
  check_owner "$A"
  check_owner "$B"
  why="$(disk_room "$disk_up_gb" BYOC_LAB_DISK_GB "the lab (its upgrade step takes about 26 GiB at its peak)")" || die "$why"
  : >"$report"
  echo "$run_start" >"$sd/run-start"
  echo "$install_mode" >"$sd/install-mode"
  echo "$egress_mode" >"$sd/egress-mode"
  # A new cell A has a new admin token, and a new cell B a new signer
  # Secret: never use the last run's tokens.
  rm -f "$sd/auth-a" "$sd/auth-b" "$sd/auth-b.new" "$sd/auth-dex" "$sd/auth-dex2"
  build_images "$tag"
  make_cluster "$A" 0
  make_cluster "$B" 2 "$b_pods" "$b_services"
  for c in a b; do cert_manager "$c"; done
  load_images "$A" "$tag"
  load_images "$B" "$tag"
  install_a
  edge_up
  firewall
  node_dns
  enroll
  install_b
  how="$install_mode install"
  [[ "$egress_mode" != proxy ]] || how+=", out only through a proxy"
  step 0 "up: cell A (controlOnly) and cell B (remote, $how) are Ready"
  auth b || rc=1
  step "$rc" "up: B's admin signed in through Dex and made B's first API token at a B gateway"
  ((rc)) || { gate_snap after-mint; root_wait; }
}

# root_wait: up's last step. A new remote cell's workers start with an
# empty mount of the gateways' root ConfigMap (#2451). A gateway's pass
# writes the root (within 30 s), kubelet then updates each pod's copy (up
# to about 2 minutes; docs kubernetes/remote-cell-keys.mdx), and the
# node's next key read takes the gateways' approval keys. Until then the
# node can check no API token record, and a call with an API token that
# lands on it gets 503 with Retry-After (the gate run of 2026-12-27 failed
# create-exec, tokens and drain on it). So up waits here until every B
# node pins a root (aerolvm_gateway_roots{pinned} at least 1) and has its
# first answer on the approved identity file, which it checks with an
# approval key (aerolvm_identity_waiting 0). The PASS line holds the
# seconds that took: the window a new cell's admin sees after the first
# API token. A node that does not get there within root_wait_max seconds
# is a FAIL that names it, with the two values it last showed.
#
# Each poll asks every node again: a pod that restarts after it was ready
# starts with an empty root again. A poll passes only when every node it
# lists is ready and it lists as many nodes as the most any poll listed:
# b_nodes swallows kubectl's errors, so one short list (no workers in it)
# must not pass on the gateways alone. The most any poll listed knows only
# the polls before, so a poll must also list a gateway and a worker: on the
# first poll, a failed call for the workers would otherwise pass on the
# gateways, which are ready first. A node's NOTE comes once, the first
# time it is ready. The cap holds inside a poll too: a poll still asking
# when the time is up ends there and does not count.
root_wait() {
  local t0=$SECONDS end=$((SECONDS + root_wait_max)) p pod state noted=" " left listed most=0 why="" gw wk
  while :; do
    left="" listed=0 gw=0 wk=0
    for p in $(b_nodes); do
      if ((SECONDS >= end)); then
        why="${why:- the time ran out before a poll asked every B node}"
        break 2
      fi
      p="${p#b:}" pod="${p#*/}"
      listed=$((listed + 1))
      case "${p%%/*}" in "$NS") gw=1 ;; "$WNS") wk=1 ;; esac
      state="$(pod_vars "${p%%/*}" "$pod" | root_ready 2>/dev/null || true)"
      if [[ "$state" != yes ]]; then
        left="$left $pod (${state:-no expvar answer})"
      elif [[ "$noted" != *" $pod "* ]]; then
        noted="$noted$pod "
        note "up: $pod pins the gateways' root and has its identity file answer, $((SECONDS - t0)) s after the first API token"
      fi
    done
    ((listed > most)) && most=$listed
    if ((listed == most && gw && wk)) && [[ -z "$left" ]]; then
      step 0 "up: every B node pins the gateways' root and has its identity file answer, $((SECONDS - t0)) s after the first API token"
      return 0
    fi
    why="$left"
    if [[ -z "$why" ]] && ((listed < most)); then
      why=" the last poll listed $listed of the $most B nodes"
    elif [[ -z "$why" ]] && ((listed > 0)); then
      why=" the last poll listed no gateway or no worker"
    fi
    ((SECONDS >= end)) && break
    sleep 5
  done
  step 1 "up: every B node pins the gateways' root and has its identity file answer within $root_wait_max s" "not yet:${why:- no B node found}"
}

# root_ready: a B node's expvar JSON on stdin. Prints yes when the node
# pins a gateway root and waits for no identity file answer, else the two
# values it shows (a series it lacks counts as not there yet).
root_ready() {
  j "'yes' if (d.get('aerolvm_gateway_roots') or {}).get('pinned', 0) >= 1 and d.get('aerolvm_identity_waiting', 1) == 0 else 'pinned %s, waiting %s' % ((d.get('aerolvm_gateway_roots') or {}).get('pinned', 'none'), d.get('aerolvm_identity_waiting', 'none'))"
}

# probe <host> <port>...: from a pod in B (behind B's firewall, as every
# pod there is), one TCP connect per host:port pair; prints "host:port ok"
# or "host:port no".
probe() {
  local out
  kb -n "$NS" delete pod byoc-lab-probe --ignore-not-found --wait=true >/dev/null
  "$ROOT/scripts/kind-load-image.sh" "$B" "$python_image" || die "loading $python_image into $B"
  kb -n "$NS" apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: byoc-lab-probe
spec:
  restartPolicy: Never
  securityContext: { runAsNonRoot: true, runAsUser: 65534, seccompProfile: { type: RuntimeDefault } }
  containers:
    - name: probe
      image: $python_image
      imagePullPolicy: Never
      securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }
      command: [python3, -c]
      args:
        - |
          import socket, sys
          a = sys.argv[1:]
          for h, p in zip(a[::2], a[1::2]):
              try:
                  socket.create_connection((h, int(p)), 5).close(); print(h + ":" + p, "ok")
              except OSError:
                  print(h + ":" + p, "no")
$(for x in "$@"; do printf '        - "%s"\n' "$x"; done)
YAML
  kb -n "$NS" wait --for=jsonpath='{.status.phase}'=Succeeded pod/byoc-lab-probe --timeout=3m >/dev/null || true
  out="$(kb -n "$NS" logs byoc-lab-probe 2>&1)"
  kb -n "$NS" delete pod byoc-lab-probe --wait=false >/dev/null
  echo "$out"
}

check_only443() {
  local aip api join link apiport joinport linkport out
  if [[ "$(b_egress)" == proxy ]]; then
    check_onlyproxy
    return 0
  fi
  aip="$(node_ip "$A-control-plane")"
  api="$(node_ip byoc-edge-api)" join="$(node_ip byoc-edge-join)" link="$(node_ip byoc-edge-link)"
  apiport="$(ka -n "$NS" get svc byoc-lab-entry -o jsonpath='{.spec.ports[?(@.name=="api")].nodePort}')"
  joinport="$(ka -n "$NS" get svc byoc-lab-entry -o jsonpath='{.spec.ports[?(@.name=="join")].nodePort}')"
  linkport="$(ka -n "$NS" get svc aerolvm-link -o jsonpath='{.spec.ports[0].nodePort}')"
  out="$(probe "$api" 443 "$join" 443 "$link" 443 "$aip" "$apiport" "$aip" "$joinport" "$aip" "$linkport" "$aip" 6443)"
  rc=0
  grep -q "^$api:443 ok" <<<"$out" && grep -q "^$join:443 ok" <<<"$out" && grep -q "^$link:443 ok" <<<"$out" || rc=1
  step "$rc" "only443: a pod in B reaches A's API, join and link through the forwarders on 443" "$(tr '\n' ' ' <<<"$out")"
  rc=0
  if grep -q "^$aip:.* ok" <<<"$out" || ! grep -q "^$aip:6443 no" <<<"$out"; then rc=1; fi
  step "$rc" "only443: a pod in B reaches none of A's own ports (API, join, link, Kubernetes)" "$(tr '\n' ' ' <<<"$out")"
  out="$(docker logs byoc-edge-link 2>&1 | grep -c '^conn ' || true)"
  rc=0
  [[ "$out" -gt 0 ]] || rc=1
  step "$rc" "only443: the gateways' links went through the link forwarder ($out connections)"
}

# check_onlyproxy (proxy mode, #2128): B's way out is the customer's proxy
# alone. A pod in B reaches the proxy, and neither the forwarders nor A's
# own ports straight. The proxy's log shows tunnels to the link (the
# gateways), the join (the gateways' and workers' joins) and the API (B's
# operator, by name). Each forwarder's log shows every connection it took
# came from the proxy's address: none came straight from a B node, so
# the link and the joins B runs on went through the proxy. A NOTE lists
# every tunnel's target, so a sandbox image pulled through the proxy (an
# ECR Public host) shows there too, and every refusal.
check_onlyproxy() {
  local aip api join link proxy apiport joinport linkport out pl rc t n m counts name
  aip="$(node_ip "$A-control-plane")" proxy="$(node_ip "$proxy_name")"
  api="$(node_ip byoc-edge-api)" join="$(node_ip byoc-edge-join)" link="$(node_ip byoc-edge-link)"
  apiport="$(ka -n "$NS" get svc byoc-lab-entry -o jsonpath='{.spec.ports[?(@.name=="api")].nodePort}')"
  joinport="$(ka -n "$NS" get svc byoc-lab-entry -o jsonpath='{.spec.ports[?(@.name=="join")].nodePort}')"
  linkport="$(ka -n "$NS" get svc aerolvm-link -o jsonpath='{.spec.ports[0].nodePort}')"
  out="$(probe "$proxy" "$proxy_port" "$api" 443 "$join" 443 "$link" 443 "$aip" "$apiport" "$aip" "$joinport" "$aip" "$linkport" "$aip" 6443)"
  rc=0
  grep -qx "$proxy:$proxy_port ok" <<<"$out" || rc=1
  [[ "$(grep -c ' no$' <<<"$out" || true)" == 7 ]] || rc=1
  step "$rc" "onlyproxy: a pod in B reaches the proxy, and neither the forwarders nor A's own ports straight" "$(tr '\n' ' ' <<<"$out")"
  pl="$(docker logs "$proxy_name" 2>&1 || true)"
  rc=0 counts=""
  for t in "$link:443" "$join:443" byoc-edge-api:443; do
    n="$(awk -v t="$t" '$1 == "connect" && $NF == t' <<<"$pl" | wc -l | tr -d ' ')"
    ((n > 0)) || rc=1
    counts+=" $t $n,"
  done
  step "$rc" "onlyproxy: the gateways' links, the joins and B's operator's API calls went through the proxy (tunnels to${counts%,})"
  rc=0 counts=""
  for name in link join api; do
    read -r n m < <(docker logs "byoc-edge-$name" 2>&1 | awk -v p="$proxy" '$1 == "conn" && $3 == "from" {n++; if ($4 != p) m++} END {print n + 0, m + 0}')
    ((n > 0 && m == 0)) || rc=1
    counts+=" $name $n ($m not from the proxy),"
  done
  step "$rc" "onlyproxy: every connection the forwarders took came from the proxy, none straight from B:${counts%,}"
  note "onlyproxy: the proxy's tunnels by target: $(awk '$1 == "connect" {print $NF}' <<<"$pl" | sort | uniq -c | awk '{printf "%s%s %s", s, $2, $1; s = ", "}')"
  note "onlyproxy: the proxy's refusals and failures: $(grep -cE '^(refused|failed) ' <<<"$pl" || true)$(grep -E '^(refused|failed) ' <<<"$pl" | head -n 3 | sed 's/^/; /' | tr -d '\n' || true)"
}

# signin_base: the version of B's identity file that A's cell holds, once
# it is a signed one; nothing after 3 minutes with none. A B gateway signs
# B's Helm file as version 1 on a pass after B is up, and a proposal on
# version 0 made before then goes stale when version 1 lands. After an
# earlier run the version is the console's. The cell's last answer is in
# <state-dir>/signin-file.
signin_base() {
  local out base i
  for i in $(seq 1 90); do
    out="$(api a GET /cluster/signin/file || true)"
    printf '%s' "$out" >"$sd/signin-file"
    base="$(j "d['version'] if d['version'] >= 1 and d['source'] in ('gateway', 'console') else ''" <<<"$out" 2>/dev/null)" || base=""
    [[ -n "$base" ]] && break
    sleep 2
  done
  printf '%s' "$base"
}

# b_identity: the identity file each B node uses, as its counters show it:
# one line per gateway and worker pod, "<namespace>/<pod> <approved
# version> <file hash>", sorted. A pod whose counters could not be read
# shows "unread".
b_identity() {
  local node out
  while read -r node; do
    [[ -n "$node" ]] || continue
    node="${node#b:}"
    out="$(pod_vars "${node%%/*}" "${node#*/}" |
      j "str(d['aerolvm_identity_file_approved_version']) + ' ' + ','.join(sorted(d['aerolvm_identity_file_info']))" 2>/dev/null)" || out=unread
    printf '%s %s\n' "$node" "${out:-unread}"
  done < <(b_nodes) | sort
}

# check_cli_signin (#2819): the managed-cell guide's Step 3 by the guide's
# token path, with the aerolvm CLI a customer runs. The guide's own
# `aerolvm login` signs in through a browser or a device code, which
# cannot run here. So the step checks that a B gateway offers that
# sign-in (its discovery document lists an issuer with a CLI client,
# without which login offers none), then takes the token path: Dex's
# password grant gives the ID token that sign-in would, and `aerolvm login
# --token-stdin` at a B gateway takes it (stdin, never the command line).
# `aerolvm token create` makes an API token there, which the gateway
# signs. Then that token alone makes a sandbox through a B gateway and
# runs a command in it. The CLI runs with PATH and HOME only (env -i), and
# keeps its login in a config folder of its own under the state folder:
# no AEROLVM_* or SB_* setting of the caller's shell reaches it.
check_cli_signin() {
  local cli="$sd/aerolvm-cli" cfg="$sd/cli-config" port out rc id tok key
  local -a clean=(env -i PATH="$PATH" HOME="${HOME:-$sd}" XDG_CONFIG_HOME="$cfg")
  if ! command -v go >/dev/null 2>&1; then
    step 1 "cli-signin: build the aerolvm CLI" "needs go on PATH"
    return
  fi
  if ! out="$(cd "$ROOT" && go build -o "$cli" ./cmd/aerolvm 2>&1)"; then
    step 1 "cli-signin: build the aerolvm CLI" "$(tail -3 <<<"$out")"
    return
  fi
  port="$(reach b)" || { step 1 "cli-signin: reach a B gateway" "no port-forward"; return; }
  # What the guide's `aerolvm login` reads first: it offers a sign-in only
  # for an issuer with a CLI client (cmd/aerolvm cliIssuers). B's file
  # names one (identity_file). Not needed by the token path below, so a
  # miss is reported and the step goes on.
  out="$(curl -s --max-time 30 "http://127.0.0.1:$port/.well-known/aerolvm-auth" || true)"
  rc=0
  [[ "$(j "[i.get('name') for i in (d.get('issuers') or []) if d.get('identity_enabled') and (i.get('clients') or {}).get('cli') == 'byoc-lab']" <<<"$out" 2>/dev/null)" == "['byoc-lab-dex']" ]] || rc=1
  step "$rc" "cli-signin: a B gateway offers the guide's sign-in (an issuer with a CLI client)" "$(cut -c1-200 <<<"$out")"
  dex_login || { step 1 "cli-signin: sign in with B's identity provider" "no ID token from Dex"; return; }
  mkdir -p "$cfg"
  rc=0
  out="$(sed -n 's/^Authorization: Bearer //p' "$sd/auth-dex" |
    "${clean[@]}" "$cli" login "http://127.0.0.1:$port" --name byoc-b --token-stdin 2>&1)" || rc=1
  rm -f "$sd/auth-dex"
  step "$rc" "cli-signin: aerolvm login at a B gateway takes B's identity provider's sign-in" "$(tail -2 <<<"$out")"
  ((rc)) && return
  # The token is stdout's only line; the notes go to stderr.
  rc=0
  tok="$("${clean[@]}" "$cli" token create --name "byoc-lab-cli-$(date +%s)" \
    --role runner --team byoc --expires-in 1h 2>"$sd/cli-token-err")" || rc=1
  [[ "$tok" == avm_* ]] || rc=1
  step "$rc" "cli-signin: aerolvm token create makes an API token at the B gateway" "$(tail -2 "$sd/cli-token-err" 2>/dev/null)"
  ((rc)) && return
  token_file cli-token "$tok"
  tok=""
  key="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
  out="$(curl -s --max-time 120 -H "@$sd/cli-token" -H 'Content-Type: application/json' -H "Idempotency-Key: $key" \
    -X POST "http://127.0.0.1:$port/v1/sandboxes" -d '{"image":"'"$sandbox_image"'","runtime":"docker","container_command":["sleep","36000"]}' || true)"
  rc=0
  id="$(j "d['id']" <<<"$out" 2>/dev/null)" || rc=1
  step "$rc" "cli-signin: that token makes a sandbox through a B gateway" "$(cut -c1-200 <<<"$out")"
  if ((rc == 0)); then
    # The sandbox's shell works the sum out: the answer is not the command.
    # shellcheck disable=SC2016
    out="$(curl -s --max-time 120 -H "@$sd/cli-token" -H 'Content-Type: application/json' \
      -X POST "http://127.0.0.1:$port/v1/sandboxes/$id/toolbox/process/execute" -d '{"command":"echo byoc-$((40+2))"}' || true)"
    rc=0
    grep -q byoc-42 <<<"$out" || rc=1
    step "$rc" "cli-signin: the sandbox runs a command with that token" "$(cut -c1-200 <<<"$out")"
    curl -s -o /dev/null --max-time 60 -H "@$sd/cli-token" -X DELETE "http://127.0.0.1:$port/v1/sandboxes/$id" || true
  fi
  # The token ends within the hour it was made for; the folder goes with down.
  rm -f "$sd/cli-token"
}

# check_signin (#2168): a sign-in change on Aerol's path (planned: Aerol
# proposes none yet). The lab proposes it on A with A's admin token, as
# Aerol will with a fleet ticket; B's own people may not. Nothing uses it
# while it waits at B's gateways. B's admin approves it at a B gateway
# with the SHA-256 of the file they read; then A's cell holds it as
# Aerol's version, B's
# gateways use it, and sign-in through Dex still works. B's Helm file
# (identity_file) stays the install's: it names Dex, and the change keeps
# its jwks_file, which a console change may keep but never add or change.
# Each run proposes a new display name, so a second run is a new change.
check_signin() {
  local id base out rc body sum code port first i
  id="byoc-lab-$(date +%s)"
  base="$(signin_base)"
  out="$(cat "$sd/signin-file" 2>/dev/null || true)"
  rc=0
  [[ "$base" =~ ^[1-9][0-9]*$ && -s "$sd/identity.yaml" ]] || rc=1
  step "$rc" "signin: A's cell holds a signed sign-in version" "$(cut -c1-200 <<<"$out")"
  ((rc)) && return 0
  sed "s/^    display_name: BYOC lab Dex\$/    display_name: BYOC lab Dex ($id)/" "$sd/identity.yaml" >"$sd/identity-$id.yaml"
  body="$(python3 -c 'import json,sys; print(json.dumps({"id": sys.argv[1], "base_version": int(sys.argv[2]), "content": open(sys.argv[3]).read()}))' "$id" "$base" "$sd/identity-$id.yaml")"
  out="$(api a POST /cluster/signin/proposals "$body" || true)"
  first="$(j "d['status'] + ' ' + d['created_at']" <<<"$out" 2>/dev/null)" || first=""
  rc=0
  [[ "$first" == "pending "* ]] && grep -qF -- "($id)" "$sd/identity-$id.yaml" || rc=1
  step "$rc" "signin: Aerol proposes a change on A" "$(cut -c1-200 <<<"$out")"
  ((rc)) && return 0
  out="$(api a POST /cluster/signin/proposals "$body" || true)"
  rc=0
  [[ "$(j "d['status'] + ' ' + d['created_at']" <<<"$out" 2>/dev/null)" == "$first" ]] || rc=1
  step "$rc" "signin: the same proposal sent again is the same proposal" "$(cut -c1-200 <<<"$out")"
  # B's gateways read A's proposals over the link.
  sum="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$sd/identity-$id.yaml")"
  for i in $(seq 1 30); do
    out="$(api b GET "/identity/signin/proposals/$id" || true)"
    [[ "$(j "d['status']" <<<"$out" 2>/dev/null)" == pending ]] && break
    sleep 2
  done
  rc=0
  [[ "$(j "d['status'] + ' ' + d['content_sha256']" <<<"$out" 2>/dev/null)" == "pending $sum" ]] || rc=1
  [[ "$(api b GET /identity/signin/file | j "d['version']" 2>/dev/null)" == "$base" ]] || rc=1
  step "$rc" "signin: it waits at a B gateway, and B keeps version $base" "$(cut -c1-200 <<<"$out")"
  ((rc)) && return 0
  port="$(reach b)" || port=""
  code="$(curl -s -o "$sd/last-body" -w '%{http_code}' --max-time 60 -H "@$sd/auth-b" -H 'Content-Type: application/json' \
    -X POST "http://127.0.0.1:$port/v1/identity/signin/proposals/$id/approve" -d '{"base_version":'"$base"',"content_sha256":"'"$sum"'"}' || true)"
  rc=0
  [[ "$code" == 200 || "$code" == 202 ]] || rc=1
  step "$rc" "signin: B's admin approves it at a B gateway ($code)" "$(cut -c1-200 "$sd/last-body")"
  ((rc)) && return 0
  for i in $(seq 1 60); do
    out="$(api a GET /cluster/signin/file || true)"
    [[ "$(j "d['source'] + ' ' + d.get('proposal_id', '')" <<<"$out" 2>/dev/null)" == "console $id" ]] && break
    sleep 2
  done
  rc=0
  [[ "$(j "d['source'] + ' ' + d.get('proposal_id', '') + ' ' + str(d['version'] > $base)" <<<"$out" 2>/dev/null)" == "console $id True" ]] || rc=1
  step "$rc" "signin: A's cell holds it as the console's version" "$(cut -c1-200 <<<"$out")"
  for i in $(seq 1 30); do
    out="$(api b GET /identity/signin/file || true)"
    [[ "$(j "d.get('proposal_id', '')" <<<"$out" 2>/dev/null)" == "$id" ]] && break
    sleep 2
  done
  rc=0
  [[ "$(j "d.get('proposal_id', '')" <<<"$out" 2>/dev/null)" == "$id" ]] || rc=1
  # Sign-in through Dex still works on the new version.
  if dex_login; then
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 30 -H "@$sd/auth-dex" "http://127.0.0.1:$port/v1/cluster/members" || true)"
  else
    code=none
  fi
  rm -f "$sd/auth-dex"
  [[ "$code" == 200 ]] || rc=1
  step "$rc" "signin: B's gateways use it, and a Dex sign-in still works ($code)" "$(cut -c1-200 <<<"$out")"
}

# check_signin_pending (#2168): a proposal changes nothing while it waits.
# Aerol proposes on A a file that adds a second issuer, B's second Dex
# (dex2), bound to admin. Every check an approval runs passes on it. While
# it waits at B's gateways, A's cell keeps its version, no B node's
# identity file changes, and a sign-in through dex2 gets 401 at a B
# gateway while one through Dex gets 200. Then Aerol withdraws it, and it
# leaves B's list. The file names dex2 by its URL alone: a console change
# may add no jwks_file, and no node fetches dex2's keys, since B's admin
# never approves it.
check_signin_pending() {
  local id base out cur rc body before after code1 code2 code port i
  id="byoc-lab-pending-$(date +%s)"
  rc=0
  (dex_up dex2) || rc=1
  base="$(signin_base)"
  [[ "$base" =~ ^[1-9][0-9]*$ && -s "$sd/identity.yaml" ]] || rc=1
  step "$rc" "signin-pending: dex2 is up on B, and A's cell holds a signed sign-in version" "$(cut -c1-200 "$sd/signin-file" 2>/dev/null)"
  ((rc)) && return 0
  # Every B node on the cell's version first: a change still on its way
  # (signin's) must not count as this proposal's.
  for i in $(seq 1 18); do
    before="$(b_identity)"
    [[ -n "$before" ]] && ! grep -qv -- " $base [^ ][^ ]*\$" <<<"$before" && break
    sleep 10
  done
  rc=0
  [[ -n "$before" ]] && ! grep -qv -- " $base [^ ][^ ]*\$" <<<"$before" || rc=1
  step "$rc" "signin-pending: every B node uses version $base" "$(tr '\n' ';' <<<"$before" | cut -c1-300)"
  ((rc)) && return 0
  python3 -c 'import sys
t = open(sys.argv[1]).read()
iss = "  - name: byoc-lab-dex2\n    display_name: BYOC lab Dex 2\n    url: " + sys.argv[2] + "\n    audiences: [byoc-lab]\n    claims: { username: email }\n"
bind = "  - issuer: byoc-lab-dex2\n    group: byoc-lab-admins\n    role: admin\n    team: \"*\"\n"
assert t.count("\nbindings:\n") == 1 and t.endswith("\n")
sys.stdout.write(t.replace("\nbindings:\n", "\n" + iss + "bindings:\n") + bind)' \
    "$sd/identity.yaml" "${dex_issuer%/dex}/dex2" >"$sd/identity-$id.yaml" || : >"$sd/identity-$id.yaml"
  body="$(python3 -c 'import json,sys; print(json.dumps({"id": sys.argv[1], "base_version": int(sys.argv[2]), "content": open(sys.argv[3]).read()}))' "$id" "$base" "$sd/identity-$id.yaml")"
  out="$(api a POST /cluster/signin/proposals "$body" || true)"
  rc=0
  [[ "$(j "d['status']" <<<"$out" 2>/dev/null)" == pending ]] && grep -qF -- "byoc-lab-dex2" "$sd/identity-$id.yaml" || rc=1
  step "$rc" "signin-pending: Aerol proposes a second issuer, dex2, on A" "$(cut -c1-200 <<<"$out")"
  ((rc)) && return 0
  # B's gateways read A's proposals over the link. The proposal's own page
  # runs the checks an approval runs (base, expiry, hidden runes, parse, no
  # new jwks_file), with no network call. They must all pass, so the rows
  # below hold for a file B's admin could approve, not for a broken one.
  for i in $(seq 1 30); do
    out="$(api b GET "/identity/signin/proposals/$id" || true)"
    [[ "$(j "d['status']" <<<"$out" 2>/dev/null)" == pending ]] && break
    sleep 2
  done
  rc=0
  [[ "$(j "d['status'] + ' ' + str(len(d['checks']) > 0 and all(c['pass'] for c in d['checks']))" <<<"$out" 2>/dev/null)" == "pending True" ]] || rc=1
  step "$rc" "signin-pending: it waits at a B gateway, and every check an approval runs passes" "$(j "'; '.join(('PASS ' if c['pass'] else 'FAIL ') + c['text'] for c in d['checks'])" <<<"$out" 2>/dev/null | cut -c1-400)"
  ((rc)) && return 0
  # A node takes a new approved file within a minute of it; give each that
  # long to take one it must not. Then read every side again.
  sleep 70
  after="$(b_identity)"
  out="$(api b GET "/identity/signin/proposals/$id" || true)"
  cur="$(api a GET /cluster/signin/file || true)"
  rc=0
  [[ "$(j "d['status']" <<<"$out" 2>/dev/null)" == pending ]] || rc=1
  [[ "$(j "str(d['version'])" <<<"$cur" 2>/dev/null)" == "$base" ]] || rc=1
  [[ "$after" == "$before" ]] || rc=1
  step "$rc" "signin-pending: 70 s on, it still waits, A's cell keeps version $base, and no B node's identity file changes" "status $(j "d['status']" <<<"$out" 2>/dev/null); A: $(cut -c1-120 <<<"$cur"); B: $(diff <(echo "$before") <(echo "$after") | tr '\n' ';' | cut -c1-300)"
  port="$(reach b)" || port=""
  code2=none code1=none
  if dex_login dex2; then
    code2="$(curl -s -o /dev/null -w '%{http_code}' --max-time 30 -H "@$sd/auth-dex2" "http://127.0.0.1:$port/v1/cluster/members" || true)"
  fi
  if dex_login; then
    code1="$(curl -s -o /dev/null -w '%{http_code}' --max-time 30 -H "@$sd/auth-dex" "http://127.0.0.1:$port/v1/cluster/members" || true)"
  fi
  rm -f "$sd/auth-dex" "$sd/auth-dex2"
  rc=0
  [[ "$code2" == 401 && "$code1" == 200 ]] || rc=1
  step "$rc" "signin-pending: a sign-in through dex2 gets 401 at a B gateway, one through Dex 200 ($code2, $code1)"
  code="$(api_code a DELETE "/cluster/signin/proposals/$id")"
  for i in $(seq 1 30); do
    out="$(api b GET /identity/signin/proposals || true)"
    [[ "$(j "str(any(p['id'] == '$id' for p in d['proposals']))" <<<"$out" 2>/dev/null)" == False ]] && break
    sleep 2
  done
  rc=0
  [[ "$code" == 204 && "$(j "str(any(p['id'] == '$id' for p in d['proposals']))" <<<"$out" 2>/dev/null)" == False ]] || rc=1
  step "$rc" "signin-pending: Aerol withdraws it ($code), and it leaves B's list" "$(cut -c1-200 <<<"$out")"
}

check_members() {
  local want out missing
  want="$(kb -n "$NS" get aerolnodes -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}')"
  out="$(api a GET /cluster/members | j "'\n'.join(m['node_id'] + ' ' + str(m.get('alive')) + ' ' + m.get('role', '') for m in d['members'])" || true)"
  missing="$(while read -r n; do [[ -z "$n" ]] || grep -q "^$n True" <<<"$out" || echo "$n"; done <<<"$want")"
  rc=0
  [[ -n "$want" && -z "$missing" ]] || rc=1
  step "$rc" "members: A lists every B gateway and worker alive" "missing: $(tr '\n' ' ' <<<"$missing"); members: $(tr '\n' ';' <<<"$out")"
}

# create <body extras>: prints the new sandbox's id, or the answer. A 503
# with Retry-After is sent again after the wait it asks for (30 s at
# most), up to 3 times, as the SDKs re-send a create (MaxRetries 3,
# MaxRetryAfterMs 30000, sdk/go/internal/apiclient/client.go). A B node
# answers so before it can check the API token (root_wait, #2451); a 503
# is a refusal before any work, so a second send makes no second sandbox.
# Each retry is a NOTE on stderr: $(create) gets only the id. Each create
# has one Idempotency-Key, the same on its retries, as the SDKs send it
# (newIdempotencyKey in sdk/go/internal/apiclient/idempotency.go): should
# a send the client saw fail have made the sandbox, its retry gets that
# sandbox back, not a second one.
create() {
  local port out="" code after retry key
  key="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
  for retry in 0 1 2 3; do
    port="$(reach b)" || break
    : >"$sd/create-headers"
    out="$(curl -s -D "$sd/create-headers" -w '\n%{http_code}' --max-time "${api_max:-120}" -H "@$sd/auth-b" -H 'Content-Type: application/json' -H "Idempotency-Key: $key" \
      -X POST "http://127.0.0.1:$port/v1/sandboxes" -d '{"image":"'"$sandbox_image"'","runtime":"docker","container_command":["sleep","36000"]'"${1:-}"'}' || true)"
    code="${out##*$'\n'}" out="${out%$'\n'*}"
    after="$(retry_after "$sd/create-headers" || true)"
    if [[ "$code" != 503 || -z "$after" ]] || ((retry == 3)); then break; fi
    note "create: 503 with Retry-After $after s, retry $((retry + 1)) of 3: $(cut -c1-200 <<<"$out")" >&2
    sleep "$after"
  done
  j "d['id']" <<<"$out" 2>/dev/null || { echo "no id: $(cut -c1-300 <<<"$out")"; return 1; }
}

# retry_after <header file>: the seconds the response's Retry-After asks
# for, 30 at most; nothing when it has none or gives a date.
retry_after() {
  [[ -r "$1" ]] || return 0
  tr -d '\r' <"$1" | awk -F': *' 'tolower($1) == "retry-after" && $2 ~ /^[0-9]+$/ { v = $2 + 0; if (v > 30) v = 30 } END { if (v != "") print v }'
}

run() {
  local body
  body="$(python3 -c 'import json,sys; print(json.dumps({"command": sys.argv[1]}))' "$2")"
  api b POST "/sandboxes/$1/toolbox/process/execute" "$body" |
    j "d.get('result','')+d.get('stdout','')+d.get('stderr','')+('error: '+str(d['error']) if d.get('error') else '')" 2>/dev/null || true
}

check_create_exec() {
  local id out rc=0 since
  since="$(date -u +%FT%TZ)"
  gate_snap before-create
  id="$(create)" || rc=1
  step "$rc" "create-exec: a create through a B gateway" "$id"
  if ((rc)); then
    # A refused create says only "unauthorized": the node that refused
    # logged and counted why (aerolvm_token_record_refused_total on a
    # data node).
    counters create-exec
    cell_pins create-exec
    evidence create-exec "$since" "unknown_or_revoked|unauthorized|record|token"
  fi
  # The sandbox's shell works the sum out: the answer is not the command.
  # shellcheck disable=SC2016
  out="$(run "$id" 'echo byoc-$((40+2))')"
  rc=0
  grep -q byoc-42 <<<"$out" || rc=1
  step "$rc" "create-exec: the sandbox runs a command" "$out"
  api b DELETE "/sandboxes/$id" >/dev/null || true
}

# token_file <name> <token>: a header file for a sandbox token. printf is
# a builtin, so the token is on no command line, and the report names only
# its key id.
token_file() { (umask 077; printf 'Authorization: Bearer %s\n' "$2" >"$sd/$1"); }
kid_of() { sed -n 's/^Authorization: Bearer avmst_\([0-9]*\)\..*/\1/p' "$sd/$1"; }

# mint_within <seconds> <sandbox> <name>: a sandbox token minted through a
# B gateway into header file <name>, retried while new gateways come up.
# On failure, mint_last holds the last answer ("<code> <body>"), for the
# FAIL line. A 201's body is the token, so it is never kept.
mint_within() {
  local end=$((SECONDS + $1)) port out code tok
  mint_last="no answer"
  while ((SECONDS < end)); do
    if port="$(reach b)"; then
      out="$(curl -s -w '\n%{http_code}' --max-time 120 -H "@$sd/auth-b" -H 'Content-Type: application/json' -X POST \
        "http://127.0.0.1:$port/v1/sandboxes/$2/tokens" -d '{"expires_in":"30m"}' || true)"
      code="${out##*$'\n'}" out="${out%$'\n'*}"
      tok="$(j "d['token']" <<<"$out" 2>/dev/null || true)"
      if [[ "$tok" == avmst_* ]]; then
        token_file "$3" "$tok"
        return 0
      fi
      mint_last="${code:-000} $(tr '\n' ' ' <<<"$out" | redact | cut -c1-300)"
    fi
    sleep 3
  done
  return 1
}

# run_as <name> <sandbox> <command>: a command run through a B gateway with
# the sandbox token in header file <name> alone, no API token.
run_as() {
  local port body
  port="$(reach b)" || return 1
  body="$(python3 -c 'import json,sys; print(json.dumps({"command": sys.argv[1]}))' "$3")"
  curl -s --max-time 60 -H "@$sd/$1" -H 'Content-Type: application/json' -X POST \
    "http://127.0.0.1:$port/v1/sandboxes/$2/toolbox/process/execute" -d "$body" |
    j "d.get('result','')+d.get('stdout','')+d.get('stderr','')+('error: '+str(d['error']) if d.get('error') else '')" 2>/dev/null || true
}

# run_as_within <seconds> <name> <sandbox> <word>: run_as retried until the
# sandbox's shell prints <word>-<n>, which it works out, so the answer is
# not the command.
run_as_within() {
  local end=$((SECONDS + $1)) out=""
  while ((SECONDS < end)); do
    # shellcheck disable=SC2016
    out="$(run_as "$2" "$3" "echo $4-\$((40+2))")"
    grep -q "$4-42" <<<"$out" && { echo "$out"; return 0; }
    sleep 3
  done
  echo "$out"
  return 1
}

gateway_pods() { kb -n "$NS" get pods -l app.kubernetes.io/component=gateway -o jsonpath='{.items[*].metadata.name}' 2>/dev/null || true; }

# signer_phases: each B gateway's gateway_signer in /health, read through
# the API server's pod proxy, so every gateway answers, not only the one a
# forward reaches.
signer_phases() {
  local p
  for p in $(gateway_pods); do
    printf '%s=%s ' "$p" "$(kb get --raw "/api/v1/namespaces/$NS/pods/$p:21212/proxy/health" 2>/dev/null |
      j "d.get('gateway_signer','')" 2>/dev/null || echo '?')"
  done
}

# all_ready <phases>: every gateway in signer_phases' list is ready.
all_ready() {
  local p
  [[ -n "${1// /}" ]] || return 1
  for p in $1; do [[ "$p" == *=ready ]] || return 1; done
}

# any_of <names> <names>: a name of the first list is in the second.
any_of() {
  local n
  for n in $1; do [[ " $2 " == *" $n "* ]] && return 0; done
  return 1
}

# tokens (BYOC 4b): the gateways sign sandbox tokens with keys in their
# signer Secret. A token minted through a B gateway runs a command with no
# other credential; then every B gateway pod is deleted at once. The new
# gateways read the same Secret, so the old token still works, a new one
# mints and works, and both carry the same key id: no gateway wrote new
# keys. (The identity JWKS moves to the gateways with cloud identity, in
# 4b's next part; this step checks the token key instead.)
check_tokens() {
  local id rc out old t0 end left phases kid1 kid2 since
  since="$(date -u +%FT%TZ)"
  id="$(create)" || { step 1 "tokens: a sandbox for the tokens" "$id"; return; }
  rc=0
  mint_within 60 "$id" token-old || rc=1
  kid1="$(kid_of token-old 2>/dev/null || true)"
  out="key id ${kid1:-none}"
  ((rc == 0)) || out+="; last answer: $mint_last"
  step "$rc" "tokens: a sandbox token minted through a B gateway" "$out"
  mints_per_pod "$id" before "$since"
  rc=0
  out="$(run_as_within 60 token-old "$id" before)" || rc=1
  step "$rc" "tokens: the token alone runs a command in its sandbox" "$out"
  phases="$(signer_phases)"
  rc=0
  all_ready "$phases" || rc=1
  step "$rc" "tokens: every B gateway's signer is ready" "$phases"

  old="$(gateway_pods)"
  kb -n "$NS" delete pod -l app.kubernetes.io/component=gateway --wait=false >/dev/null
  t0=$SECONDS
  end=$((SECONDS + 300))
  while ((SECONDS < end)); do
    left="$(gateway_pods)"
    if [[ -n "$left" ]] && ! any_of "$old" "$left" &&
      kb -n "$NS" wait --for=condition=Ready pod -l app.kubernetes.io/component=gateway --timeout=10s >/dev/null 2>&1; then
      break
    fi
    sleep 5
  done
  rc=0
  [[ -n "$left" ]] && ! any_of "$old" "$left" || rc=1
  step "$rc" "tokens: every B gateway pod deleted at once and made again" "$((SECONDS - t0)) s; was: $old; now: $left"

  rc=0
  out="$(run_as_within 180 token-old "$id" after)" || rc=1
  step "$rc" "tokens: the token minted before still runs a command" "$((SECONDS - t0)) s after the delete: $out"
  rc=0
  mint_within 120 "$id" token-new || { rc=1; out="last answer: $mint_last"; }
  kid2="$(kid_of token-new 2>/dev/null || true)"
  ((rc)) || out="$(run_as_within 60 token-new "$id" new)" || rc=1
  step "$rc" "tokens: a token minted by the new gateways runs a command" "key id ${kid2:-none}: $out"
  mints_per_pod "$id" after "$since"
  rc=0
  [[ -n "$kid1" && "$kid1" == "$kid2" ]] || rc=1
  step "$rc" "tokens: both tokens carry the same key id: the new gateways wrote no new keys" "${kid1:-none} and ${kid2:-none}"
  phases="$(signer_phases)"
  note "tokens: the new gateways' signers: $phases"
  api b DELETE "/sandboxes/$id" >/dev/null || true
}

# create_within <seconds> <what>: a create retried until one works.
create_within() {
  local end=$((SECONDS + $1)) id t0=$SECONDS
  while ((SECONDS < end)); do
    if id="$(create)"; then
      step 0 "$2: a create works $((SECONDS - t0)) s after"
      api b DELETE "/sandboxes/$id" >/dev/null || true
      return 0
    fi
    sleep 3
  done
  step 1 "$2: no create worked in $1 s" "$id"
}

check_failover() {
  local leader gw
  leader="$(api a GET /cluster/leader | j "d['leader']" 2>/dev/null || true)"
  if [[ -z "$leader" ]]; then
    step 1 "failover: A names its Raft leader"
  else
    ka -n "$NS" delete pod "$leader" --wait=false >/dev/null
    create_within 120 "failover: A's leader $leader deleted"
  fi
  gw="$(kb -n "$NS" get pods -l app.kubernetes.io/component=gateway -o jsonpath='{.items[0].metadata.name}')"
  kb -n "$NS" delete pod "$gw" --wait=false >/dev/null
  create_within 180 "failover: B's gateway $gw deleted"
}

check_drain() {
  local id owner end state rc ready
  id="$(create)" || { step 1 "drain: a sandbox to drain" "$id"; return; }
  owner="$(api b GET "/cluster/placements/$id" | j "d['owner']['node_id']" 2>/dev/null || true)"
  if [[ -z "$owner" ]]; then
    step 1 "drain: the sandbox's worker is known" "$id"
    api b DELETE "/sandboxes/$id" >/dev/null || true
    return
  fi
  kb -n "$NS" annotate aerolnode "$owner" aerolvm.io/decommission=true --overwrite >/dev/null
  end=$((SECONDS + 600))
  while ((SECONDS < end)); do
    state="$(kb -n "$NS" get aerolnodes -o jsonpath="{range .items[?(@.metadata.name==\"$owner\")]}{.status.state}{end}" || echo "?")"
    [[ -z "$state" || "$state" == Removed ]] && break
    sleep 10
  done
  rc=0
  [[ -z "$state" || "$state" == Removed ]] || rc=1
  step "$rc" "drain: worker $owner, decommissioned through the link, leaves the cell" "state ${state:-gone}"
  rc=0
  ready="$(workers_serving 600 "$owner")" || rc=1
  step "$rc" "drain: a new worker serves in B ($ready of $b_workers Serving workers besides $owner)"
  create_within 120 "drain: after $owner left"
  api b DELETE "/sandboxes/$id" >/dev/null || true
}

# A port-forward to B's edge (the gateway Service's 443), up when it
# answers HTTPS for the domain at all (Caddy picks its certificate by the
# name, so a bare address would get no handshake). edge_preview uses it.
b_edge_answers() { curl -sk -o /dev/null --max-time 2 --resolve "$domain:$port_edge:127.0.0.1" "https://$domain:$port_edge/"; }
edge_forward() {
  local i
  b_edge_answers && return 0
  port_forward b "$sd/pf-b-edge.log" -n "$NS" port-forward svc/aerolvm-gateway "$port_edge:443"
  for i in $(seq 1 30); do
    b_edge_answers && return 0
    sleep 1
  done
  return 1
}

# serve <id> <name>: a busybox nc loop in the sandbox answers HTTP on 8080
# with "byoc-preview". It runs as `sh /tmp/<name>.sh`, so in_worker can find
# it. base64, so no quote of the server reaches the sandbox's shell twice.
serve() {
  local srv
  srv="$(printf '%s\n' 'while :; do printf "HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nbyoc-preview" | nc -l -p 8080; done' | base64 | tr -d '\n')"
  run "$1" "echo $srv | base64 -d >/tmp/$2.sh && (setsid sh /tmp/$2.sh >/dev/null 2>&1 </dev/null &) && echo started" >/dev/null
}

# edge_preview <host>: what B's edge answers at https://<host>/ through the
# port-forward, as "<code> <body>". A port-forward brings the connection
# into the gateway pod on its loopback, and the gateway's TLS listener
# hands every loopback arrival to its own HTTPS site (tls-mux route 0,
# pkg/caddy/static_routes.go), never to the sandbox's worker. So this is
# a note, not the check: preview is.
edge_preview() {
  local code
  edge_forward || { echo "000 no port-forward"; return 0; }
  code="$(curl -sk -o "$sd/preview-body" -w '%{http_code}' --max-time 10 --resolve "$1:$port_edge:127.0.0.1" "https://$1:$port_edge/" || true)"
  printf '%s %s' "${code:-000}" "$(tr '\n' ' ' <"$sd/preview-body" 2>/dev/null | redact | cut -c1-200)"
}

# fetcher_up: a pod in B (byoc-lab-fetch) that preview and in_b_fetch run
# their fetches in. It waits until the pod runs.
fetcher_up() {
  [[ "$(kb -n "$NS" get pod byoc-lab-fetch -o jsonpath='{.status.phase}' 2>/dev/null || true)" == Running ]] && return 0
  kb -n "$NS" delete pod byoc-lab-fetch --ignore-not-found --wait=true >/dev/null
  "$ROOT/scripts/kind-load-image.sh" "$B" "$python_image" || die "loading $python_image into $B"
  kb -n "$NS" apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: byoc-lab-fetch
  labels: { app: byoc-lab-fetch }
spec:
  restartPolicy: Never
  securityContext: { runAsNonRoot: true, runAsUser: 65534, seccompProfile: { type: RuntimeDefault } }
  containers:
    - name: fetch
      image: $python_image
      imagePullPolicy: Never
      securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }
      command: [python3, -c, "import time; time.sleep(86400)"]
YAML
  kb -n "$NS" wait --for=condition=Ready pod/byoc-lab-fetch --timeout=3m >/dev/null
}

# in_b_fetch <host> <address> [<port>]: https://<host>/ fetched from the
# fetcher pod at <address>:<port> (443), with <host> as the TLS name and
# the Host, as "<code> <body>" (the body on one line, cut to 200
# characters), or "000 <error>" when no HTTP answer came. The connection
# arrives at the address's own pod, as a load balancer delivers one, not
# on its loopback.
in_b_fetch() {
  local out
  fetcher_up || { echo "000 no fetcher pod"; return 0; }
  out="$(kb -n "$NS" exec byoc-lab-fetch -- python3 -I -c 'import socket, ssl, sys
host, addr, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
data = b""
try:
    with socket.create_connection((addr, port), 10) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as s:
            s.settimeout(10)
            s.sendall(("GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % host).encode())
            while len(data) < 65536:
                c = s.recv(65536)
                if not c:
                    break
                data += c
except (OSError, ValueError) as e:
    if not data:
        print("000 %s: %s" % (type(e).__name__, str(e)[:150]))
        sys.exit(0)
if not data:
    print("000 the connection closed with no answer")
    sys.exit(0)
head, _, body = data.partition(b"\r\n\r\n")
lines = head.decode("latin-1").split("\r\n")
parts = lines[0].split(" ")
code = parts[1] if len(parts) > 1 and parts[1].isdigit() else "000"
if any(l.lower().replace(" ", "") == "transfer-encoding:chunked" for l in lines[1:]):
    out = b""
    while body:
        size, _, rest = body.partition(b"\r\n")
        n = int(size.split(b";")[0] or b"0", 16)
        if n == 0:
            break
        out, body = out + rest[:n], rest[n + 2:]
    body = out
print(code + " " + " ".join(body.decode("utf-8", "replace").split())[:200])' "$1" "$2" "${3:-443}" 2>&1 | redact | tail -n 1)" || true
  # kubectl's own error (no pod, no exec) is no answer either.
  [[ "$out" =~ ^[0-9]{3}( |$) ]] || out="000 $(cut -c1-150 <<<"$out")"
  printf '%s' "$out"
}

# preview <host>: what B's edge answers at https://<host>/, as "<code>
# <body>": fetched from a pod in B at the gateway Service, so the
# connection reaches a gateway pod's own address, as one from the edge's
# load balancer does. Fails when no HTTP answer came (a reset, a timeout,
# no fetcher pod), so no answer is never read as an answer.
preview() {
  local out
  out="$(in_b_fetch "$1" "aerolvm-gateway.$NS.svc")"
  [[ -n "$out" && "$out" != 000* ]] || return 1
  printf '%s' "$out"
}

# preview_wait <host> <answers|influx|gone> <seconds>: until the preview URL
# answers the sandbox's server (answers: "200 byoc-preview"), a placement
# in flux (influx: 503), or a host with no route (gone: 404). The last two
# take either known body for the code, so any other 503 or 404 still
# fails: with ingress proxy routing a gateway's own router answers them
# (503 "sandbox is moving; retry", 404 "not found",
# pkg/api/ingressproxy/router.go), and on a gateway without it the edge's
# routes do (503 "Sandbox placement in flux", 404 "Sandbox not found").
# Prints the last answer; fails at the bound.
preview_wait() {
  local out="" ok=1 end=$((SECONDS + $3))
  while ((SECONDS < end)); do
    if out="$(preview "$1")"; then
      case "$2" in
        answers) [[ "$out" == "200 byoc-preview" ]] && ok=0 ;;
        influx) [[ "$out" == "503 Sandbox placement in flux"* || "$out" == '503 {"error":"sandbox is moving; retry"}'* ]] && ok=0 ;;
        gone) [[ "$out" == "404 Sandbox not found"* || "$out" == '404 {"error":"not found"}'* ]] && ok=0 ;;
      esac
      ((ok == 0)) && break
    fi
    sleep 3
  done
  echo "$out"
  return "$ok"
}

# in_worker <worker pod> <name>: yes while `sh /tmp/<name>.sh` runs in that
# worker's pod, no when it does not, error when kubectl exec fails. The
# runtime container runs containerd, so a runc sandbox's processes are its
# descendants and show in its /proc. The pattern's [d] keeps grep from
# finding its own command line.
in_worker() {
  local pat="${2%?}[${2: -1}]\\.sh" out
  if ! out="$(kb -n "$WNS" exec "$1" -c runtime -- sh -c "grep -l '$pat' /proc/[0-9]*/cmdline 2>/dev/null | head -n 1" 2>/dev/null)"; then
    echo error
  elif [[ -n "$out" ]]; then
    echo yes
  else
    echo no
  fi
}

# workers_serving <seconds> <deleted node>: until B has b_workers Serving
# worker AerolNodes besides the deleted node, then prints how many. Neither
# B's phase (it counts servers and gateways only) nor .status.workers.ready
# shows this: that counts the deleted node while it still serves, and is
# only as fresh as the last full cluster reconcile.
workers_serving() {
  local n=0 end=$((SECONDS + $1))
  while ((SECONDS < end)); do
    n="$(kb -n "$NS" get aerolnodes -o jsonpath='{range .items[?(@.spec.role=="worker")]}{.metadata.name}={.status.state}{"\n"}{end}' 2>/dev/null |
      grep -v "^$2=" | grep -c '=Serving$' || true)"
    ((${n:-0} >= b_workers)) && break
    sleep 10
  done
  echo "${n:-0}"
  ((${n:-0} >= b_workers))
}

# previews: a busybox nc loop in the sandbox answers HTTP on 8080; the
# port is exposed through a B gateway, and its preview URL is fetched from
# B's edge, the gateway Service, by a pod in B (preview). What the same
# URL gets through the port-forward is a note (edge_preview).
check_previews() {
  local id url host out="" rc=0 since
  if [[ "$(b_mode)" == pod ]]; then
    skip "previews: pod mode has no edge, so no sandbox links (issue #2127)"
    return 0
  fi
  since="$(date -u +%FT%TZ)"
  id="$(create)" || { step 1 "previews: a create for the preview" "$id"; return 0; }
  serve "$id" srv
  url="$(api b POST "/sandboxes/$id/ports/8080" '{}' | j "d['public_url']" 2>/dev/null || true)"
  host="${url#*://}" host="${host%%/*}" host="${host%%:*}"
  if [[ "$host" != *".$domain" ]]; then
    step 1 "previews: port 8080 exposed with a URL on $domain" "${url:-no URL}"
    api b DELETE "/sandboxes/$id" >/dev/null || true
    return 0
  fi
  step 0 "previews: port 8080 exposed with a URL on $domain" "$url"
  out="$(preview_wait "$host" answers 120)" || rc=1
  step "$rc" "previews: the preview URL answers through B's edge" "$(cut -c1-200 <<<"$out")"
  note "previews: through the port-forward to B's edge (arrives on the gateway's loopback): $(edge_preview "$host")"
  previews_per_pod "$host" "$id" "$since"
  api b DELETE "/sandboxes/$id" >/dev/null || true
}

# check_abandoned: a sandbox left on a deleted node (route wall, N2). In
# remote mode A's servers take no user's call, so a B gateway runs the
# DELETE and sends it to A as its own proposal, which A takes only for a
# node in its deny set. The worker is deleted with force while its pod
# still runs, as `aerolvm delete node --force` does: the sandbox (no
# recreate policy) is orphaned from it, and nothing may forward to it.
#
# Before the DELETE the step checks that the preview route turned to "in
# flux". After the 204 it checks what goes with the sandbox: that route,
# then the worker's AerolNode and pod (the pod holds the sandbox's
# container and the worker's own rows, on emptyDir volumes), and that a new
# worker serves. sandboxd does not act on its own node's deletion, so the
# sandbox's container runs until the operator retires the pod: the step
# notes how long it still ran after the 204.
check_abandoned() {
  local id owner code end lines rc url host out node pod ready t0 seen=0 probe errs=0
  if [[ "$(b_mode)" == pod ]]; then
    skip "abandoned: it reads the sandbox through its preview URL, and pod mode has no edge (issue #2127)"
    return 0
  fi
  id="$(create)" || { step 1 "abandoned: a sandbox to leave behind" "$id"; return 0; }
  owner="$(api b GET "/cluster/placements/$id" | j "d['owner']['node_id']" 2>/dev/null || true)"
  if [[ -z "$owner" ]]; then
    step 1 "abandoned: the sandbox's worker is known" "$id"
    api b DELETE "/sandboxes/$id" >/dev/null || true
    return 0
  fi
  serve "$id" srv-abandoned
  url="$(api b POST "/sandboxes/$id/ports/8080" '{}' | j "d['public_url']" 2>/dev/null || true)"
  host="${url#*://}" host="${host%%/*}" host="${host%%:*}"
  rc=0
  out="$(preview_wait "$host" answers 120)" || rc=1
  [[ "$(in_worker "$owner" srv-abandoned)" == yes ]] || rc=1
  step "$rc" "abandoned: the sandbox answers at its preview URL, and its server runs in worker $owner's pod" "${url:-no URL}: $(cut -c1-120 <<<"$out")"
  code="$(api_code a DELETE "/cluster/nodes/$owner?force=true")"
  rc=0
  [[ "$code" == 200 ]] || rc=1
  step "$rc" "abandoned: worker $owner deleted on A while it holds sandbox $id" "HTTP $code $(head -c 300 "$sd/last-body" 2>/dev/null)"
  if [[ "$rc" != 0 ]]; then
    api b DELETE "/sandboxes/$id" >/dev/null || true
    return 0
  fi
  # The orphaned placement's route answers 503 "in flux" until the
  # placement goes. Without that sighting the 404 checked after the DELETE
  # proves nothing: a route that never left "answers" for some other reason
  # (or one gone before the DELETE) would give the same 404.
  t0=$SECONDS
  rc=0
  out="$(preview_wait "$host" influx 60)" || rc=1
  step "$rc" "abandoned: the preview URL answers 503 (in flux) after the node delete" "$((SECONDS - t0)) s: $(cut -c1-120 <<<"$out")"
  # Until a gateway has copied A's deny set (it asks every 5 s), it cannot
  # tell a deleted node from one that died: it answers 410 for the orphan
  # and sends nothing on. 503 comes from a leader change, or from a server
  # that has not applied the orphaning yet. Both are retried; a gateway
  # that keeps answering 410 still fails at the bound.
  end=$((SECONDS + 120))
  while ((SECONDS < end)); do
    code="$(api_code b DELETE "/sandboxes/$id")"
    [[ "$code" == 503 || "$code" == 410 || "$code" == 000 ]] || break
    sleep 5
  done
  t0=$SECONDS
  rc=0
  [[ "$code" == 204 ]] || rc=1
  step "$rc" "abandoned: a DELETE through a B gateway deletes it" "HTTP $code $(head -c 300 "$sd/last-body" 2>/dev/null)"
  # The gateway ran it, not the worker: the audit line names the caller.
  lines="$(kb -n "$NS" logs -l app.kubernetes.io/component=gateway -c agent --since=10m --max-log-requests=10 2>/dev/null |
    grep "audit sandbox destroyed after its node was deleted" | grep "sandbox_id=$id" || true)"
  rc=0
  grep -q "caller_kind=[a-z]" <<<"$lines" || rc=1
  step "$rc" "abandoned: a B gateway ran the delete and named the caller" "$(head -n 1 <<<"$lines" | cut -c1-400)"
  code="$(api_code b GET "/sandboxes/$id")"
  rc=0
  [[ "$code" == 404 ]] || rc=1
  step "$rc" "abandoned: the sandbox is gone (GET 404)" "HTTP $code"
  code="$(api_code b DELETE "/sandboxes/$id")"
  rc=0
  [[ "$code" == 404 ]] || rc=1
  step "$rc" "abandoned: a second DELETE answers 404" "HTTP $code"
  # The route goes with the placement, while the container may still run.
  # The gateway then answers the host as one with no route (404); the
  # in-flux 503 staying is the route left behind. Its removal rides the
  # ingress delta, and the audit pass that puts Caddy right runs once a
  # minute.
  rc=0
  out="$(preview_wait "$host" gone 120)" || rc=1
  step "$rc" "abandoned: the preview URL ends in 404 (no route)" "$((SECONDS - t0)) s after the 204: $(cut -c1-120 <<<"${out:-no answer}")"
  # The operator retires a deleted node: its AerolNode, then its pod, go.
  # Until the pod goes, the sandbox's container keeps running in it.
  end=$((SECONDS + 600))
  while ((SECONDS < end)); do
    node="$(kb -n "$NS" get aerolnodes -o jsonpath="{range .items[?(@.metadata.name==\"$owner\")]}{.metadata.name}{end}" 2>/dev/null || echo "?")"
    pod=no
    kb -n "$WNS" get pod "$owner" >/dev/null 2>&1 && pod=yes
    if [[ "$pod" == yes ]]; then
      probe="$(in_worker "$owner" srv-abandoned)"
      [[ "$probe" == yes ]] && seen=$((SECONDS - t0))
      [[ "$probe" == error ]] && errs=$((errs + 1))
    fi
    [[ -z "$node" && "$pod" == no ]] && break
    sleep 5
  done
  rc=0
  [[ -z "$node" && "$pod" == no ]] || rc=1
  step "$rc" "abandoned: worker $owner and its pod are gone, and the sandbox's container with them" "AerolNode ${node:-gone}, pod $pod, $((SECONDS - t0)) s after the 204"
  note "abandoned: the sandbox's container still ran ${seen} s after the 204 (last seen in $owner's pod; one look about every 5 s, $errs failed); its pod was gone $((SECONDS - t0)) s after the 204"
  rc=0
  ready="$(workers_serving 600 "$owner")" || rc=1
  step "$rc" "abandoned: a new worker serves in B ($ready of $b_workers Serving workers besides $owner)"
}

netem() {
  local name img
  img="$(docker inspect -f '{{.Config.Image}}' "$A-control-plane")"
  for name in link join api; do
    if [[ -n "${BYOC_LAB_NETEM:-}" ]]; then
      # shellcheck disable=SC2086 # netem's arguments are separate words
      docker run --rm --net "container:byoc-edge-$name" --cap-add NET_ADMIN --entrypoint tc "$img" \
        qdisc replace dev eth0 root netem $BYOC_LAB_NETEM limit 100000 || die "netem on byoc-edge-$name"
    else
      docker run --rm --net "container:byoc-edge-$name" --cap-add NET_ADMIN --entrypoint tc "$img" \
        qdisc del dev eth0 root >/dev/null 2>&1 || true
    fi
  done
  echo "lab.sh: between the cells: ${BYOC_LAB_NETEM:-no netem}" >&2
}

# vars <a|b> <pod> [<namespace>]: the pod's expvar JSON, through a
# port-forward of its own. A B pod takes the same API token as its
# gateways' API: its own mirror has it.
vars() {
  local pid out i
  auth "$1" || return 0
  # In pf.pids, so a run stopped here does not leave it on port_vars, where
  # the next up's ports_free would find it.
  port_forward "$1" /dev/null -n "${3:-$NS}" port-forward "pod/$2" "$port_vars:21212"
  pid=$pf_pid
  for i in $(seq 1 20); do
    curl -s -o /dev/null --max-time 1 "http://127.0.0.1:$port_vars/ready" && break
    sleep 0.5
  done
  out="$(curl -s --max-time 10 -H "@$sd/auth-$1" "http://127.0.0.1:$port_vars/debug/vars" || true)"
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  pf_forget "$pid"
  printf '%s' "$out"
}

# Per-pod evidence (#2197, #2198). A call through a Service reaches a pod
# the lab cannot name, and a FAIL line alone gives the next reader nothing
# to look for. So tokens and previews also run once at each B gateway pod
# alone, through a port-forward to that pod, and on a wrong answer keep
# what every pod logged and counted meanwhile, in <state-dir>/evidence.

# redact_tokens and redact: what the lab writes from a pod (logs, counters,
# an error body) with no token in it: an API, sandbox or fleet-ticket token,
# a Bearer value, a JWT (Dex's ID token), or a PEM private key, whole, on
# one line (escaped) or over many. A key block is dropped up to its END
# line, or 200 lines when none comes, so a log line that only names the
# header cannot blank the rest of the file. Both also blank the value of
# a JSON string field, escaped or not, whose name ends in token, secret,
# password or authorization, in any case and with any prefix
# ("sandbox_token", "Authorization"), and the same names with _previous
# after them (SB_PAT_TOKEN_PREVIOUS, the old operator token a rotation
# keeps for a while): those hold secrets with no fixed
# shape, such as a node's hex admin token or a join id.secret. redact also
# blanks such a field as key=value (token=, SB_PAT_TOKEN=,
# client_secret='...'), in log lines. redact_tokens keeps JSON valid, for
# the counters.
redact_tokens() {
  perl -pe '
    if ($pem) {
      $pem = 0 if /-----END [A-Z0-9 ]*PRIVATE KEY-----/ || ++$pem_lines >= 200;
      $_ = ""; next;
    }
    s/-----BEGIN ([A-Z0-9 ]*)PRIVATE KEY-----.*?-----END \1PRIVATE KEY-----/[private key redacted]/g;
    if (s/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*/[private key redacted]/s) { $pem = 1; $pem_lines = 0; $_ .= "\n" }
    s{(bearer\s+)[A-Za-z0-9._~+/=-]+}{$1\[redacted\]}gi;
    s{(^|[^A-Za-z0-9])(avm[a-z]*_)[A-Za-z0-9._~+/=-]{6,}}{$1$2\[redacted\]}g;
    s{eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*}{\[jwt redacted\]}g;
    my $k = q{[A-Za-z0-9_.-]*(?:token|secret|password|authorization)(?:_previous)?};
    s{("$k"\s*:\s*)"(?:[^"\\]|\\.)*"}{$1"\[redacted\]"}gi;
    s{(\\"$k\\"\s*:\s*)\\"(?:[^"\\]|\\[^"])*\\"}{$1\\"\[redacted\]\\"}gi;
  '
}
redact() {
  redact_tokens | perl -pe '
    my $k = q{[A-Za-z0-9_.-]*(?:token|secret|password|authorization)(?:_previous)?};
    s{(^|[^A-Za-z0-9_.-])($k=)("[^"]*"|\x27[^\x27]*\x27|[^\s,&;]+)}{$1$2\[redacted\]}gi;
  '
}

# at_pod <a|b> <namespace> <pod> <remote port>: a port-forward to that one
# pod on port_pod, its pid in pod_pf, once kubectl says it listens.
# pod_done stops it. port_forward empties the log before kubectl starts:
# the background shell's own redirect may run after the first read below,
# which would then take the last call's "Forwarding from" line for this
# one's.
at_pod() {
  local i
  port_forward "$1" "$sd/pf-pod.log" -n "$2" port-forward "pod/$3" "$port_pod:$4"
  pod_pf=$pf_pid
  for i in $(seq 1 40); do
    grep -q '^Forwarding from' "$sd/pf-pod.log" && return 0
    kill -0 "$pod_pf" 2>/dev/null || break
    sleep 0.25
  done
  pod_done
  return 1
}
pod_done() {
  kill "$pod_pf" 2>/dev/null || true
  wait "$pod_pf" 2>/dev/null || true
  pf_forget "$pod_pf"
}

# pod_call <pod> <method> <path> [<json>]: a call to one B gateway pod's
# API alone, as "<code> <body>", the body on one line and whole: the
# caller redacts it before it cuts it, so a cut never splits a token where
# the patterns no longer see it.
pod_call() {
  local out code
  auth b || { echo "000 no client token"; return 0; }
  at_pod b "$NS" "$1" 21212 || { echo "000 no port-forward to $1"; return 0; }
  out="$(curl -s -w '\n%{http_code}' --max-time 60 -H "@$sd/auth-b" -H 'Content-Type: application/json' -X "$2" \
    "http://127.0.0.1:$port_pod/v1$3" ${4:+-d "$4"} || true)"
  pod_done
  code="${out##*$'\n'}" out="${out%$'\n'*}"
  printf '%s %s' "${code:-000}" "$(tr '\n' ' ' <<<"$out")"
}

# pod_preview <pod> <host>: what one B gateway pod's edge answers at
# https://<host>/, as "<code> <body>".
pod_preview() {
  local code
  : >"$sd/pod-preview-body"
  at_pod b "$NS" "$1" 443 || { echo "000 no port-forward to $1"; return 0; }
  code="$(curl -sk -o "$sd/pod-preview-body" -w '%{http_code}' --max-time 10 --resolve "$2:$port_pod:127.0.0.1" "https://$2:$port_pod/" || true)"
  pod_done
  printf '%s %s' "${code:-000}" "$(tr '\n' ' ' <"$sd/pod-preview-body" | redact | cut -c1-200)"
}

# b_nodes: every B gateway and worker pod, as b:<namespace>/<pod>.
b_nodes() {
  kb -n "$NS" get pods -l app.kubernetes.io/component=gateway -o jsonpath='{range .items[*]}b:{.metadata.namespace}/{.metadata.name}{"\n"}{end}' 2>/dev/null || true
  kb -n "$WNS" get pods -o jsonpath='{range .items[*]}b:{.metadata.namespace}/{.metadata.name}{"\n"}{end}' 2>/dev/null || true
}

# pod_vars <namespace> <pod>: a B pod's expvar JSON, read on the pod with
# the node's own admin token (SB_PAT_TOKEN): B's nodes take it only on
# their own admin listener (pod_get). The client token is what is under
# test, and a node that refuses it would show no counters. The token is
# expanded in the pod, on no command line here. The agent image has bash
# but no curl or wget, so the call goes over bash's /dev/tcp, as HTTP/1.0
# (the answer ends when the connection closes). An answer with no
# memstats is no expvar page: vars then asks with the client token.
pod_vars() {
  local out
  out="$(pod_get "$1" "$2" /debug/vars)"
  [[ "$out" == *'"memstats"'* ]] || out="$(vars b "$2" "$1")"
  printf '%s' "$out"
}

# pod_get <namespace> <pod> <path>: the body of a GET to the pod's own
# admin listener, with the node's admin token, as pod_vars reads it. A
# gateway's or worker's pod has no SB_PAT_TOKEN in its env: its join wrote
# the node's own into /etc/sandboxd/sandboxd.env, where sandboxd and its
# tools read it, so the call reads it there, without the quotes a value may
# carry. With no token it sends no call at all, rather than an empty
# Bearer the node would refuse, and pod_vars asks with the client token.
# The chart gives the admin token a listener of its own, on the pod's
# loopback (SB_PAT_LOCAL_LISTEN, 127.0.0.1:21219): the API port refuses
# it from any address, loopback too (401, counted as
# aerolvm_auth_failures_total operator local_only), since a port-forward
# or a mesh sidecar brings outside callers in on loopback. So the call
# goes to that listener, and to the API port only on a node without one.
pod_get() {
  # shellcheck disable=SC2016
  kb -n "$1" exec "$2" -c agent -- timeout 15 bash -c 't="${SB_PAT_TOKEN:-}"
[ -n "$t" ] || t="$(sed -n "s/^SB_PAT_TOKEN=//p" /etc/sandboxd/sandboxd.env 2>/dev/null | tail -n 1)"
q="$(printf "\047")"
t="${t%\"}" t="${t#\"}" t="${t%"$q"}" t="${t#"$q"}"
[ -n "$t" ] || exit 3
l="${SB_PAT_LOCAL_LISTEN:-}"
[ -n "$l" ] || l="$(sed -n "s/^SB_PAT_LOCAL_LISTEN=//p" /etc/sandboxd/sandboxd.env 2>/dev/null | tail -n 1)"
l="${l%\"}" l="${l#\"}" l="${l%"$q"}" l="${l#"$q"}"
[ -n "$l" ] || l="127.0.0.1:${SB_API_PORT:-21212}"
h="${l%:*}" h="${h#[}" h="${h%]}"
[ -n "$h" ] || h=127.0.0.1
exec 3<>"/dev/tcp/$h/${l##*:}" || exit 1
printf "GET %s HTTP/1.0\r\nHost: 127.0.0.1\r\nAuthorization: Bearer %s\r\n\r\n" "$1" "$t" >&3
sed "1,/^\r\$/d" <&3' _ "$3" 2>/dev/null || true
}

# gate_snap <name>: what a token check in B reads, kept in
# <state-dir>/evidence/gate/<name>: every B pod's counters (cell generation,
# signer, identity mirror, record refusals among them), each gateway's
# approval key id and signing generation, and each pod's log lines on the
# signer and on cell generation resets since the run began. Taken right
# after the mint and right before the first create: in one run a token
# worked at the mint and got 401 everywhere minutes later, so the diff of
# the two names what changed in between. No route shows the approval keys
# a worker holds; its record refusals by reason stand for them.
gate_snap() {
  local dir="$sd/evidence/gate/$1" p ns pod out line
  snap "$dir"
  for p in $(b_nodes); do
    p="${p#b:}" ns="${p%%/*}" pod="${p#*/}"
    if [[ "$ns" == "$NS" ]]; then
      # The node operator's own tool: the route answers no client token.
      # It prints the key id and the generation, never key material.
      out="$(kb -n "$ns" exec "$pod" -c agent -- sandboxd gateway-signer approval-key 2>&1 || true)"
      note "gate $1: $pod: $(tr '\n' ' ' <<<"$out" | redact | cut -c1-300)"
    fi
    out="$(kb -n "$ns" logs "$pod" -c agent --since-time="$run_start" 2>/dev/null | grep -E 'gateway signer|restored to an earlier point|cell generation' | redact || true)"
    note "gate $1: $pod: $(grep -c . <<<"$out" || true) signer or generation log lines"
    while IFS= read -r line; do [[ -z "$line" ]] || note "gate $1: $pod: $line"; done < <(tail -n 3 <<<"$out" | cut -c1-400)
  done
  [[ "$1" == after-mint ]] && return 0
  while IFS= read -r line; do note "gate after-mint to $1: $line"; done < <(delta "$sd/evidence/gate/after-mint" "$dir")
}

# snap <dir>: every B pod's expvar JSON, as <dir>/<pod>.json.
snap() {
  local p
  mkdir -p "$1"
  for p in $(b_nodes); do
    p="${p#b:}"
    pod_vars "${p%%/*}" "${p#*/}" | redact_tokens >"$1/${p#*/}.json"
  done
}

# pem_ids <file>: the id of each certificate in a PEM file as
# cluster.CACertHash makes it: sha256: and the hex SHA-256 of its public
# key. For a ca.crt these are the node's cell ids, in file order
# (cluster.ClusterTLS.CellIDs), the ones a token record must name.
pem_ids() {
  local line blk=""
  while IFS= read -r line; do
    [[ "$line" == "-----BEGIN CERTIFICATE-----" ]] && blk=""
    blk+="$line"$'\n'
    [[ "$line" == "-----END CERTIFICATE-----" ]] || continue
    printf 'sha256:%s ' "$( (openssl x509 -pubkey -noout <<<"$blk" | openssl pkey -pubin -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1) 2>/dev/null || true)"
  done <"$1"
}

# cell_pins <tag>: each B pod's cell ids (pem_ids of its ca.crt) and its
# node cert's names, as NOTE lines. A token record that names another
# cell is refused as unknown_or_revoked. Both come from the node cert's
# Secret, which the pod mounts as its cluster TLS folder (the operator's
# cluster-tls volume); only ca.crt and tls.crt are read, never the key.
# The certificates stay in <state-dir>/evidence/<tag>/pins.
cell_pins() {
  local dir="$sd/evidence/$1/pins" p ns pod f ids sans s
  mkdir -p "$dir"
  for p in $(b_nodes); do
    p="${p#b:}" ns="${p%%/*}" pod="${p#*/}" f="$dir/${p#*/}"
    s="$(kb -n "$ns" get pod "$pod" -o jsonpath='{.spec.volumes[?(@.name=="cluster-tls")].secret.secretName}' 2>/dev/null || true)"
    : >"$f-ca.crt"
    : >"$f-node.crt"
    if [[ -n "$s" ]]; then
      kb -n "$ns" get secret "$s" -o jsonpath='{.data.ca\.crt}' 2>/dev/null | base64 -d >"$f-ca.crt" 2>/dev/null || true
      kb -n "$ns" get secret "$s" -o jsonpath='{.data.tls\.crt}' 2>/dev/null | base64 -d >"$f-node.crt" 2>/dev/null || true
    fi
    ids="$(pem_ids "$f-ca.crt")"
    sans="$( (openssl x509 -in "$f-node.crt" -noout -text | grep -A1 'Subject Alternative Name' | tail -n 1 | tr -d ' ') 2>/dev/null || true)"
    note "$1: $pod: cell ids ${ids:-none read}; node cert names ${sans:-none read} (Secret ${s:-none})"
  done
}

# delta <before> <after>: for each pod, the routing, token and link
# counters that moved between two snaps. The whole snaps stay on disk.
delta() {
  python3 -c 'import json, os, re, sys
keep = re.compile(r"ingress|route|relay|forward|proxy|token|sign|gateway|placement|owner|link|misdirect|refus|wall|mirror|identity|key|revok|record|cell|approv|generation", re.I)
def flat(d, pre=""):
    out = {}
    if isinstance(d, dict):
        for k, v in d.items():
            if k not in ("memstats", "cmdline"):
                out.update(flat(v, pre + k + "."))
    elif isinstance(d, (int, float)) and not isinstance(d, bool):
        out[pre[:-1]] = d
    return out
def load(path):
    with open(path) as fh:
        return flat(json.load(fh))
for f in sorted(os.listdir(sys.argv[2])):
    try:
        b = load(os.path.join(sys.argv[2], f))
    except (OSError, ValueError):
        print(f[:-5] + ": no counters")
        continue
    try:
        a = load(os.path.join(sys.argv[1], f))
    except (OSError, ValueError):
        a = {}  # no snap before: the counts since the pod started
    moved = ["%s %+g" % (k, b[k] - a.get(k, 0)) for k in sorted(b) if keep.search(k) and b[k] != a.get(k, 0)]
    print(f[:-5] + ": " + (", ".join(moved[:60]) or "nothing moved"))' "$1" "$2"
}

# evidence <tag> <since> <pattern>: the log of every B gateway and worker
# pod and every A server since <since> (RFC 3339), all containers, kept
# whole but for tokens (redact) in <state-dir>/evidence/<tag>. NOTE lines
# name, for each pod, its WARN and ERROR lines, those naming <pattern> (an
# extended regex) first.
evidence() {
  local dir="$sd/evidence/$1" p c ns pod f warn hits
  mkdir -p "$dir"
  for p in $(b_nodes) $(ka -n "$NS" get pods -l app.kubernetes.io/component=server -o jsonpath='{range .items[*]}a:{.metadata.namespace}/{.metadata.name}{"\n"}{end}' 2>/dev/null || true); do
    c="${p%%:*}" p="${p#*:}"
    ns="${p%%/*}" pod="${p#*/}" f="$dir/$c-$pod.log"
    "k$c" -n "$ns" logs "$pod" --all-containers --prefix --since-time="$2" 2>&1 | redact >"$f" || true
    warn="$(grep -E 'level=(WARN|ERROR)|"level":"(warn|error)"' "$f" || true)"
    hits="$( (grep -E "$3" <<<"$warn" || true; grep -v -E "$3" <<<"$warn" || true) | grep -v '^$' | head -n 4 | cut -c1-400 || true)"
    note "evidence $1 $c/$pod: $(grep -c -E "$3" "$f" || true) lines name it, $(grep -c . <<<"$warn" || true) WARN/ERROR; log $f"
    while IFS= read -r line; do [[ -z "$line" ]] || note "evidence $1 $c/$pod: $line"; done <<<"$hits"
  done
}

# counters <tag>: each B pod's routing, token and link counters since it
# started, as NOTE lines; the snap stays in <state-dir>/evidence/<tag>.
counters() {
  local line
  snap "$sd/evidence/$1/counters"
  while IFS= read -r line; do note "$1: counters since start: $line"; done < <(delta "$sd/evidence/$1/none" "$sd/evidence/$1/counters")
}

# logs: every B pod's and A server's log since up began (its
# <state-dir>/run-start; this process's start when up never ran here),
# kept in <state-dir>/evidence/logs, and each pod's token and routing
# counters. Run it before down, which takes the logs with the clusters.
logs() {
  local since
  since="$(cat "$sd/run-start" 2>/dev/null || true)"
  counters logs
  cell_pins logs
  evidence logs "${since:-$run_start}" "unknown_or_revoked|unauthorized|refus|in flux|misdirect"
  # Proxy mode: the proxy's log too, each tunnel and refusal (it logs no
  # header, so no password).
  if [[ "$(b_egress)" == proxy ]]; then
    mkdir -p "$sd/evidence/logs"
    docker logs "$proxy_name" >"$sd/evidence/logs/proxy.log" 2>&1 || true
    note "logs: the proxy's log, $(grep -c '^connect ' "$sd/evidence/logs/proxy.log" || true) tunnels; log $sd/evidence/logs/proxy.log"
  fi
}

# mints_per_pod <sandbox> <tag> <since>: one sandbox-token mint at each B
# gateway pod alone, a NOTE line each. Any answer but 201 keeps the
# evidence. A 201's body is the token: only its key id is written.
mints_per_pod() {
  local p out bad=0
  for p in $(gateway_pods); do
    out="$(pod_call "$p" POST "/sandboxes/$1/tokens" '{"expires_in":"30m"}')"
    if [[ "$out" == "201 "* ]]; then
      out="201 key id $(sed -n 's/.*"token": *"avmst_\([0-9]*\)\..*/\1/p' <<<"$out")"
    else
      bad=1
      out="$(redact <<<"$out" | cut -c1-300)"
    fi
    note "tokens ($2): a mint at $p alone: $out"
  done
  ((bad == 0)) || evidence "tokens-$2" "$3" "$1|token|sign"
}

# The route a gateway's TLS listener (tls-mux) takes for a preview, seen
# from the gateway's own pod (#2198). Both run Perl, which the agent image
# has (Debian's perl-base): it has no curl, dig or Python.
#
# route_lookup_pl asks the pod's route responder (SB_ROUTE_DNS_ADDR,
# 127.0.0.1:53053) the question tls-mux's SNI route asks for a name,
# "A <name>.rt.internal.", and prints the answer: the rcode, then each
# record (A: the address it dials, CNAME: the owner's name, which it
# resolves and dials). The responder answers only its own pod.
# shellcheck disable=SC2016
route_lookup_pl='use strict; use IO::Socket::INET;
my $buf = "";
sub name { my ($o) = @_; my (@l, $end);
  while ($o < length $buf) { my $n = ord(substr($buf, $o, 1));
    if ($n == 0) { $o++; last }
    if (($n & 0xC0) == 0xC0) { $end = $o + 2 unless defined $end; $o = unpack("n", substr($buf, $o, 2)) & 0x3FFF; next }
    push @l, substr($buf, $o + 1, $n); $o += $n + 1 }
  return (join(".", @l), defined $end ? $end : $o) }
my $addr = $ENV{SB_ROUTE_DNS_ADDR} || "127.0.0.1:53053";
my $q = pack("n6", int(rand(65535)), 0, 1, 0, 0, 0) . join("", map { chr(length $_) . $_ } split /\./, $ARGV[0]) . "\0" . pack("n2", 1, 1);
my $s = IO::Socket::INET->new(PeerAddr => $addr, Proto => "udp") or do { print "no socket to $addr: $!\n"; exit 0 };
$s->send($q);
my $rin = ""; vec($rin, fileno($s), 1) = 1;
select(my $rout = $rin, undef, undef, 3) or do { print "no answer from $addr in 3 s\n"; exit 0 };
(defined $s->recv($buf, 4096) && length($buf) >= 12) or do { print "no answer from $addr: $!\n"; exit 0 };
my ($flags, $an) = (unpack("n4", $buf))[1, 3];
my %rc = (0 => "NOERROR", 2 => "SERVFAIL", 3 => "NXDOMAIN", 5 => "REFUSED");
my ($x, $o) = name(12); $o += 4; my @out;
for (1 .. $an) { ($x, $o) = name($o); my ($t, $len) = (unpack("n2 N n", substr($buf, $o, 10)))[0, 3]; $o += 10;
  if ($t == 1 && $len == 4) { push @out, "A " . join(".", unpack("C4", substr($buf, $o, 4))) }
  elsif ($t == 5) { push @out, "CNAME " . (name($o))[0] }
  else { push @out, "type $t" }
  $o += $len }
print(($rc{$flags & 15} // "rcode " . ($flags & 15)) . (@out ? " " . join(", ", @out) : "") . " (at $addr)\n");'
#
# caddy_get_pl GETs a path from the pod's Caddy admin API
# (SB_CADDY_ADMIN_URL: the admin socket on the chart's pods) and prints
# the body.
# shellcheck disable=SC2016
caddy_get_pl='use strict; use IO::Socket::INET; use IO::Socket::UNIX;
my $u = $ENV{SB_CADDY_ADMIN_URL} || "http://127.0.0.1:2019"; my $s;
if ($u =~ m{^unix://(.+)$}) { $s = IO::Socket::UNIX->new(Peer => $1) }
elsif ($u =~ m{^https?://([^/]+)}) { $s = IO::Socket::INET->new(PeerAddr => $1) }
$s or do { print "{\"lab_error\": \"no Caddy admin API at $u\"}\n"; exit 0 };
print $s "GET $ARGV[0] HTTP/1.0\r\nHost: localhost\r\n\r\n";
local $/; my $r = <$s> // ""; $r =~ s/^.*?\r\n\r\n//s; print $r;'

# route_lookup <gateway pod> <host>: route_lookup_pl's answer for <host>.
route_lookup() {
  kb -n "$NS" exec "$1" -c agent -- perl -e "$route_lookup_pl" "$2.rt.internal" 2>&1 | tail -n 1 | cut -c1-300
}

# caddy_get <gateway pod> <path>: the body of a GET to the pod's Caddy
# admin API.
caddy_get() {
  kb -n "$NS" exec "$1" -c agent -- perl -e "$caddy_get_pl" "$2" 2>&1 || true
}

# tls_mux <layer4 servers JSON file>: each layer4 server's listen
# addresses and its routes in order, as @id[matchers>handlers], one line.
tls_mux() {
  python3 -I -c 'import json, sys
try:
    with open(sys.argv[1]) as fh:
        d = json.load(fh)
except (OSError, ValueError) as e:
    print("no layer4 config (%s)" % e)
    sys.exit(0)
out = []
if d is None:
    d = {}
if not isinstance(d, dict):
    d = {"(not an object)": d}
for name, srv in sorted(d.items()):
    if not isinstance(srv, dict):
        out.append("%s: %s" % (name, str(srv)[:150]))
        continue
    rs = srv.get("routes") or []
    shown = []
    for r in rs[:8]:
        m = ",".join(sorted(k for mm in (r.get("match") or []) for k in mm)) or "any"
        h = ">".join(x.get("handler", "?") for x in (r.get("handle") or []))
        shown.append("%s[%s>%s]" % (r.get("@id", "-"), m, h))
    more = " +%d more" % (len(rs) - 8) if len(rs) > 8 else ""
    out.append("%s on %s: %s%s" % (name, ",".join(srv.get("listen") or []), " ".join(shown), more))
print("; ".join(out) or "no layer4 servers")' "$1"
}

# l4_counts <gateway pod>: the aerolvm_route layer4 handler's lookup
# counters (caddymod L4AdminPath), on one line. tls-mux's SNI route moves
# them; a connection its loopback route takes moves none.
l4_counts() {
  caddy_get "$1" /aerolvm/l4-route | tr -s ' \n' ' ' | cut -c1-300
}

# previews_per_pod <host> <sandbox> <since>: B's edge at each gateway pod
# alone, a NOTE line each: through a port-forward (on the pod's loopback)
# and from a pod in B at the gateway pod's address, with what its route
# responder answers for the host, its tls-mux routes (the whole layer4
# config kept in <state-dir>/evidence/previews), the aerolvm_route lookup
# counters around each fetch, and every B pod's counters that moved. Then
# the owner worker's 443 alone, from a pod in B. On any wrong answer from
# a pod in B, also the owner as the cell has it and B's worker pods'
# addresses, to set against the owner's record, and the evidence. The
# port-forward's answer is not counted: a loopback arrival stays on the
# gateway (see edge_preview).
previews_per_pod() {
  local p out dir="$sd/evidence/previews" bad=0 owner line ip
  mkdir -p "$dir"
  for p in $(gateway_pods); do
    ip="$(kb -n "$NS" get pod "$p" -o jsonpath='{.status.podIP}' 2>/dev/null || true)"
    note "previews: $p: its route responder for $1: $(route_lookup "$p" "$1")"
    caddy_get "$p" /config/apps/layer4/servers | redact_tokens >"$dir/$p-layer4.json"
    note "previews: $p: layer4: $(tls_mux "$dir/$p-layer4.json")"
    snap "$dir/$p-before"
    note "previews: $p: aerolvm_route lookups before: $(l4_counts "$p")"
    out="$(pod_preview "$p" "$1")"
    note "previews: B's edge at $p alone, through a port-forward (its loopback): $out"
    note "previews: $p: aerolvm_route lookups after the port-forward: $(l4_counts "$p")"
    out="$(in_b_fetch "$1" "${ip:-none}")"
    [[ "$out" == "200 byoc-preview" ]] || bad=1
    note "previews: B's edge at $p alone, from a pod in B at ${ip:-no address}: $out"
    note "previews: $p: aerolvm_route lookups after that: $(l4_counts "$p")"
    snap "$dir/$p-after"
    while IFS= read -r line; do note "previews: counters after the calls at $p: $line"; done < <(delta "$dir/$p-before" "$dir/$p-after")
  done
  owner="$(api b GET "/cluster/placements/$2" | j "d['owner']['node_id']" 2>/dev/null || true)"
  ip="$(kb -n "$WNS" get pod "${owner:-none}" -o jsonpath='{.status.podIP}' 2>/dev/null || true)"
  out="$(in_b_fetch "$1" "${ip:-none}")"
  [[ "$out" == "200 byoc-preview" ]] || bad=1
  note "previews: the owner worker ${owner:-none} alone, from a pod in B at ${ip:-no address}: $out"
  ((bad)) || return 0
  note "previews: the owner as the cell has it: ${owner:-none}; its record: $(api b GET /cluster/members |
    j "[{k: m.get(k) for k in ('role', 'alive', 'data_plane_host', 'internal_url', 'api_url')} for m in d.get('members', []) if m.get('node_id') == '$owner']" 2>/dev/null || true)"
  note "previews: B's worker pods: $(kb -n "$WNS" get pods -o jsonpath='{range .items[*]}{.metadata.name}={.status.podIP} {end}' 2>/dev/null || true)"
  evidence previews "$3" "$1|$2${owner:+|$owner}"
}

# timed <method> <path> [<json>]: a call to B's API; the body on stdout and
# curl's own total time, in ms, in $sd/last-ms.
timed() {
  local out
  curl -s -o /dev/null --max-time 2 "http://127.0.0.1:$port_b/ready" || forward b aerolvm-gateways 21212 "$port_b" || return 1
  auth b || return 1
  out="$(curl -s --max-time 120 -H "@$sd/auth-b" -H 'Content-Type: application/json' -X "$1" -w '\n%{time_total}' \
    "http://127.0.0.1:$port_b/v1$2" ${3:+-d "$3"})"
  printf '%s\n' "${out%$'\n'*}"
  python3 -c 'import sys; print(round(float(sys.argv[1]) * 1000))' "${out##*$'\n'}" >"$sd/last-ms"
}

# a_counts: A's leader's capacity-push and failover counters, B's gateways'
# "not leader" answers and B's worker count, as one line of JSON. A has no
# lease-age metric for nodes behind the link, so the pushes it takes stand
# in: one per worker per push interval (5 s) keeps every lease well inside
# its 15 s TTL.
a_counts() {
  local leader gw nl=0 v workers t
  leader="$(api a GET /cluster/leader | j "d['leader']" 2>/dev/null || true)"
  v="$(vars a "$leader")"
  # The time of the leader's counters, before the gateways are read: a new
  # gateway's API is not up for about a minute, and waiting on it must not
  # count as push time.
  t="$(python3 -c 'import time; print(time.time())')"
  for gw in $(kb -n "$NS" get pods -o name | sed -n 's|^pod/\(aerolvm-gateway-.*\)|\1|p'); do
    nl=$((nl + $(vars b "$gw" | j "d.get('aerolvm_cluster_agent_not_leader_total', 0)" 2>/dev/null || echo 0)))
  done
  workers="$(kb -n "$NS" get aerolnodes -o name 2>/dev/null | grep -c "/aerolvm-general-" || true)"
  [[ -n "$v" ]] || v='{}'
  python3 -c 'import json, sys
d = json.loads(sys.argv[1])
print(json.dumps({"t": float(sys.argv[4]), "workers": int(sys.argv[3]),
    "pushes": d.get("aerolvm_cluster_capacity_pushes_total", 0),
    "refused": d.get("aerolvm_cluster_capacity_push_refused_total", 0),
    "on_demand": d.get("aerolvm_capacity_lease_on_demand_fetches_total", 0),
    "failovers": d.get("aerolvm_cluster_failover_recreate_total", 0) + d.get("aerolvm_cluster_failover_reassign_total", 0),
    "not_leader": int(sys.argv[2])}))' "$v" "$nl" "${workers:-0}" "$t"
}

check_latency() {
  local n="${BYOC_LAB_SAMPLES:-20}" i id out creates=() execs=() fails=0 before after rc=0 sum
  before="$(a_counts)"
  for ((i = 1; i <= n; i++)); do
    out="$(timed POST /sandboxes '{"image":"'"$sandbox_image"'","runtime":"docker","container_command":["sleep","36000"]}')"
    if ! id="$(j "d['id']" <<<"$out" 2>/dev/null)"; then
      fails=$((fails + 1))
      continue
    fi
    creates+=("$(cat "$sd/last-ms")")
    out="$(timed POST "/sandboxes/$id/toolbox/process/execute" '{"command":"true"}')"
    if j "'error' not in d or not d['error']" <<<"$out" 2>/dev/null | grep -qx True; then
      execs+=("$(cat "$sd/last-ms")")
    else
      fails=$((fails + 1))
    fi
    api b DELETE "/sandboxes/$id" >/dev/null || true
  done
  after="$(a_counts)"
  sum="$(python3 -c 'import json, sys
b, a = json.loads(sys.argv[1]), json.loads(sys.argv[2])
def p(xs, q):
    xs = sorted(int(x) for x in xs.split())
    return xs[round((len(xs) - 1) * q)] if xs else -1
c, e = sys.argv[3], sys.argv[4]
secs = a["t"] - b["t"]
want = max(a["workers"], 1) * secs / 5
pushes, refused, od, fo, nl = (a[k] - b[k] for k in ("pushes", "refused", "on_demand", "failovers", "not_leader"))
share = pushes / want if want else 0
print("create p50 %d ms p99 %d ms, exec p50 %d ms p99 %d ms; over %.0f s the leader took %d pushes from %d workers (%.0f%% of one per 5 s), refused +%d, on-demand lease fetches +%d, failovers +%d, not leader +%d"
      % (p(c, .5), p(c, .99), p(e, .5), p(e, .99), secs, pushes, a["workers"], 100 * share, refused, od, fo, nl))
sys.exit(0 if share >= 0.8 and refused == 0 and fo == 0 else 3)' "$before" "$after" "${creates[*]:-}" "${execs[*]:-}")" || rc=$?
  echo "MEASURE latency (${BYOC_LAB_NETEM:-no netem}, n=$n): $sum" | tee -a "$report"
  ((fails == 0 && rc == 0)) || rc=1
  step "$rc" "latency: ${BYOC_LAB_NETEM:-no netem}: every call worked, pushes kept coming, none refused, no failover" "$fails calls failed; $sum"
}

# The upgrade of a managed cell (7fe37dfac, plans/managed-sandbox-plane.md
# Phase 7 item 1): two rollouts, one per half, so a rollback of either
# never moves the other. A's operator starts the first when A's
# spec.version moves: the servers only (scope "servers"), with
# controlOnly.upgradeFromMin as the floor the leader checks the data
# plane against. B's operator reads that rollout as none. The second, the
# data plane (scope "data-plane"), is the fleet manager's, in the
# customer's window: it finalizes the servers-only rollout, then applies
# the data plane on A's leader. The lab makes the same calls, with
# ?driver=operator as the operator's own apply sends (a Kubernetes leader
# refuses an apply without it). They go with A's admin token, the cell's
# break-glass credential, only because the fleet manager has no rollout
# call yet (aerol-ai/microvm-billing#28); once it has, the lab should make
# the call through it. B's operator carries that one out on B's nodes. B's own
# spec.version is never raised: on a remote cell it moves nothing.
# upgrade_rollout: A's current rollout as "<scope> <state> <direction>
# <target>", scope "all" for a rollout of every node.
upgrade_rollout() {
  api a GET /cluster/upgrade | j "(d.get('scope') or 'all') + ' ' + d.get('state','') + ' ' + d.get('direction','') + ' ' + d.get('target_version','')" 2>/dev/null || true
}
# upgrade_wait <seconds> <command...>: runs the command every 15 s until
# it succeeds or the time is up; fails then.
upgrade_wait() {
  local end=$((SECONDS + $1))
  shift
  while ! "$@"; do
    ((SECONDS < end)) || return 1
    sleep 15
  done
}
upgrade_running() { [[ "$("k$1" -n "$NS" get aerolcluster aerolvm -o jsonpath='{.status.version}' 2>/dev/null)" == "$2" ]]; }
upgrade_state() { [[ "$(upgrade_rollout)" == "$1 $2 "* ]]; }
check_upgrade() {
  # Each wait's limit: 1800 s, as before (a rollout walks every node).
  local wait="${BYOC_LAB_UPGRADE_WAIT:-1800}" v_a v_b ro rc ev cond out code spec_b why since tgt
  if ! why="$(disk_room "$disk_upgrade_gb" BYOC_LAB_UPGRADE_DISK_GB "upgrade's second build")"; then
    step 1 "upgrade: Docker has room for a second build" "$why"
    return 0
  fi
  build_images "$tag2"
  load_images "$A" "$tag2"
  load_images "$B" "$tag2"

  # Without the floor, A's operator starts nothing and says why: in an
  # event of this patch's (upgrade_floor_event_text). A's status.version
  # moves only when a rollout ends, so it would still show $tag while a
  # rollout it should not have started runs: A's leader must also show no
  # rollout to $tag2. That read waits a little after the event, so a
  # rollout started with it has landed. since is 5 s early: the event's
  # time is the operator's clock, which may run a little behind this one.
  since="$(utc_ago 5)"
  ka -n "$NS" patch aerolcluster aerolvm --type merge -p "{\"spec\":{\"version\":\"$tag2\"}}" >/dev/null
  upgrade_wait "$((wait < 120 ? wait : 120))" upgrade_floor_event "$since" || true
  sleep "$((wait < 5 ? wait : 5))"
  ev="$(upgrade_floor_event_text "$since")"
  v_a="$(ka -n "$NS" get aerolcluster aerolvm -o jsonpath='{.status.version}' 2>/dev/null || true)"
  tgt="$(upgrade_target)"
  rc=0
  [[ -n "$ev" && "$v_a" == "$tag" && -n "$tgt" && "$tgt" != "$tag2" ]] || rc=1
  step "$rc" "upgrade: with no controlOnly.upgradeFromMin A's servers stay on $tag with no rollout started, and an UpgradeNotStarted event names the field" "A at ${v_a:-?}; rollout to: ${tgt:-no answer}; event: ${ev:-none}"

  # The servers only, with the data plane's release as the floor.
  ka -n "$NS" patch aerolcluster aerolvm --type merge -p "{\"spec\":{\"orchestrator\":{\"controlOnly\":{\"upgradeFromMin\":\"$tag\"}}}}" >/dev/null
  upgrade_wait "$wait" upgrade_running a "$tag2" || true
  v_a="$(ka -n "$NS" get aerolcluster aerolvm -o jsonpath='{.status.version}' 2>/dev/null || true)"
  v_b="$(kb -n "$NS" get aerolcluster aerolvm -o jsonpath='{.status.version}' 2>/dev/null || true)"
  ro="$(upgrade_rollout)"
  cond="$(ka -n "$NS" get aerolcluster aerolvm -o jsonpath='{.status.conditions[?(@.type=="ServersOnlyUpgrade")].status}' 2>/dev/null || true)"
  rc=0
  [[ "$v_a" == "$tag2" && "$ro" == "servers "* ]] || rc=1
  step "$rc" "upgrade: A's servers run $tag2, by a servers-only rollout" "A at ${v_a:-?}; rollout: ${ro:-none}"
  rc=0
  [[ "$cond" == True ]] || rc=1
  step "$rc" "upgrade: A's ServersOnlyUpgrade condition is True" "${cond:-not set}"
  rc=0
  [[ "$v_b" == "$tag" ]] || rc=1
  step "$rc" "upgrade: B's gateways and workers stay on $tag while the servers move" "B at ${v_b:-?}"

  # The fleet manager's part: finalize the servers, then the data plane.
  api a POST /cluster/upgrade/finalize >/dev/null || true
  upgrade_wait "$((wait < 300 ? wait : 300))" upgrade_state servers finalized || true
  ro="$(upgrade_rollout)"
  rc=0
  [[ "$ro" == "servers finalized "* ]] || rc=1
  step "$rc" "upgrade: the servers-only rollout is finalized" "rollout: ${ro:-none}"
  out="$(api a POST "/cluster/upgrade?driver=operator" \
    "{\"version\":\"$tag2\",\"source\":\"images\",\"scope\":\"data-plane\",\"batch\":\"1\",\"node_timeout\":\"15m\"}" || true)"
  ro="$(upgrade_rollout)"
  rc=0
  [[ "$ro" == "data-plane "* ]] || rc=1
  step "$rc" "upgrade: a data-plane rollout to $tag2 starts on A's leader, as the fleet manager starts it" "rollout: ${ro:-none}; answer: $(printf '%s' "$out" | tr -d '\n' | cut -c1-300)"
  upgrade_wait "$wait" upgrade_running b "$tag2" || true
  v_b="$(kb -n "$NS" get aerolcluster aerolvm -o jsonpath='{.status.version}' 2>/dev/null || true)"
  rc=0
  [[ "$v_b" == "$tag2" ]] || rc=1
  step "$rc" "upgrade: B's gateways and workers follow the data-plane rollout to $tag2" "B at ${v_b:-?}"
  spec_b="$(kb -n "$NS" get aerolcluster aerolvm -o jsonpath='{.spec.version}' || true)"
  ro="$(upgrade_rollout)"
  rc=0
  [[ "$spec_b" == "$tag" && "$ro" != *rollback* ]] || rc=1
  step "$rc" "upgrade: B, still asking for $spec_b, rolled nothing back" "rollout: $ro"
  create_within 120 "upgrade: after the rollout"
}
# upgrade_floor_event_text <since>: the first UpgradeNotStarted event on
# A's AerolCluster aerolvm that names controlOnly.upgradeFromMin and was
# last seen at <since> or later (UTC, to the second). An event on another
# object, or one from before the patch (a run of this step before), is
# not the patch's answer. The operator's recorder dedups a repeat into the
# same event and moves its lastTimestamp. upgrade_floor_event: there is
# one.
upgrade_floor_event_text() {
  ka -n "$NS" get events --field-selector reason=UpgradeNotStarted \
    -o jsonpath='{range .items[*]}{.involvedObject.kind}{"\t"}{.involvedObject.name}{"\t"}{.lastTimestamp}{"\t"}{.message}{"\n"}{end}' 2>/dev/null |
    awk -F '\t' -v since="$1" '$1 == "AerolCluster" && $2 == "aerolvm" && substr($3, 1, 19) >= substr(since, 1, 19) && $4 ~ /controlOnly\.upgradeFromMin/ {print substr($4, 1, 200); exit}' || true
}
upgrade_floor_event() { [[ -n "$(upgrade_floor_event_text "$1")" ]]; }
# upgrade_target: the version A's rollout goes to; "none" when A has no
# rollout (404), and nothing when A did not answer.
upgrade_target() {
  case "$(api_code a GET /cluster/upgrade)" in
    404) echo none ;;
    200) j "d.get('target_version') or '?'" <"$sd/last-body" 2>/dev/null || true ;;
  esac
}
# utc_ago <seconds>: the UTC time that many seconds ago, to the second, as
# Kubernetes writes an event's time.
utc_ago() {
  python3 -c 'import datetime as d, sys
print((d.datetime.now(d.timezone.utc) - d.timedelta(seconds=int(sys.argv[1]))).strftime("%Y-%m-%dT%H:%M:%SZ"))' "$1"
}
# cut_on <reject|drop>: B loses A, as when the customer's network to Aerol
# goes down. On each of B's nodes, TCP from B to the three forwarders, and
# in proxy mode to the proxy (B's one way out there), is refused (reject:
# a reset, as a firewall that refuses) or dropped (drop: nothing comes
# back, as a black hole). The rules go first in BYOC-LAB, before its
# ESTABLISHED rule, so the gateways' open link sessions are cut too, not
# only new ones. Each carries the comment byoc-lab-podcut, which
# cut_off takes them off by. <state-dir>/cut.on says a cut may be on, and
# cut_mine that this process put it on, so its EXIT trap takes it off.
cut_on() {
  local node n ip ips="" target="REJECT --reject-with tcp-reset"
  [[ "$1" == drop ]] && target=DROP
  for n in link join api; do ips+=" $(node_ip "byoc-edge-$n")"; done
  [[ "$(b_egress)" != proxy ]] || ips+=" $(node_ip "$proxy_name")"
  echo "$1" >"$sd/cut.on"
  cut_mine="$1"
  for node in $(kind get nodes --name "$B"); do
    {
      echo 'set -e'
      for ip in $ips; do
        echo "iptables -w 30 -I BYOC-LAB 1 -d $ip/32 -p tcp -m comment --comment byoc-lab-podcut -j $target"
      done
    } | docker exec -i "$node" bash || return 1
  done
}

# cut_off: takes every byoc-lab-podcut rule off B's nodes, then reads each
# node's chain back. Fails when one is left. Safe to run with none on.
cut_off() {
  local node left=0
  for node in $(kind get nodes --name "$B" 2>/dev/null); do
    # shellcheck disable=SC2016 # expanded on the node, not here
    echo 'iptables -w 30 -S BYOC-LAB | grep -- "--comment byoc-lab-podcut" | sed "s/^-A /-D /" | while read -r r; do iptables -w 30 $r; done' |
      docker exec -i "$node" bash >/dev/null 2>&1 || true
    docker exec "$node" iptables -w 30 -S BYOC-LAB 2>/dev/null | grep -q byoc-lab-podcut && left=1
  done
  ((left == 0)) || return 1
  rm -f "$sd/cut.on"
  cut_mine=""
}

# sb_pods <id>...: one line per pod of those sandboxes in B's sandbox
# namespace, "<id> <uid> <state> <lease ms> <exit> <message>", then "read
# ok". A failed read prints no "read ok", so it is never taken for "no
# pod". A pod is a sandbox's by its aerolvm.io/sandbox-id annotation (its
# name is the ID with a number after it). state: live (Pending or Running,
# no container ended), ended (a container's own record shows its end: the
# kubelet writes it a moment before the pod's phase) or deleting. lease ms:
# the pod's SB_POD_LEASE_MS, "-" for a pod with no lease. The message is
# the termination message's first line, spaces as "_".
sb_pods() {
  kb -n "$SNS" get pods -o json --request-timeout=10s 2>/dev/null | python3 -c '
import json, sys
ids = sys.argv[1:]
try:
    items = json.load(sys.stdin)["items"]
except Exception:
    sys.exit(1)
for p in items:
    m, s = p["metadata"], p.get("status", {})
    sid = m.get("annotations", {}).get("aerolvm.io/sandbox-id", "")
    if not sid:
        sid = next((i for i in ids if m["name"] == i or m["name"].startswith(i + "-")), "")
    if sid not in ids:
        continue
    env = {e["name"]: e.get("value") for c in p["spec"]["containers"] for e in c.get("env", [])}
    state, code, msg = "live", "-", "-"
    for c in s.get("containerStatuses", []):
        t = c.get("state", {}).get("terminated")
        if t:
            state, code = "ended", str(t.get("exitCode"))
            msg = ((t.get("message") or "-").splitlines() or ["-"])[0][:80].replace(" ", "_")
            break
    if state == "live" and m.get("deletionTimestamp"):
        state = "deleting"
    elif state == "live" and s.get("phase") not in ("Pending", "Running"):
        state = "ended"
    print(sid, m["uid"], state, env.get("SB_POD_LEASE_MS") or "-", code, msg)
print("read ok")' "$@"
}

# field <id|uid> <value> <n> <lines>: field n of the first sb_pods line whose
# id (field 1) or uid (field 2) is value; for id, live pods only.
field() {
  if [[ "$1" == id ]]; then
    awk -v v="$2" -v n="$3" '$1 == v && $3 == "live" { print $n; exit }' <<<"$4"
  else
    awk -v v="$2" -v n="$3" '$2 == v { print $n; exit }' <<<"$4"
  fi
}

# podcut (plan Phase 6 item 5 and 5.5, ER20): what a pod-mode data plane
# does when its whole link to the cell is down. S1 has failover.policy
# recreate, so its pod holds a lease (SB_POD_LEASE_MS) that its worker
# renews only after A's leader answers an ownership read; a remote worker
# reaches the leader only through a gateway's link, so a cut stops the
# renewals, and toolboxd ends S1 when the lease runs out (exit 75), so it
# never runs in two places. S2 has no policy and no lease.
#
# What the step expects comes from the lease S1's pod holds (60 s on a
# remote cell: SB_DEAD_OWNER_GRACE 120 s there, the lease half of it):
#   - a cut of a third of the lease or less: S1 lives on, its files kept
#     (a renewal read lands before its lease runs out);
#   - a cut of the lease plus 5 s or more: S1's pod ends by its lease,
#     between 3/4 of the lease and the lease plus a tenth plus 2 s into the
#     cut (45-68 s for 60 s): the last good read came at most lease/5
#     before the cut, and its grant runs one lease less lease/64; an end
#     before that is a bug too. When the link is back, S1 answers under
#     its ID again, fresh from its image (no files), from a new pod;
#   - between the two: a NOTE of what happened, no PASS or FAIL;
#   - S2 runs through any cut: the same pod, its files kept;
#   - never two live pods for S1 at once (one read a second, so a shorter
#     overlap goes unseen).
# BYOC_LAB_CUT (90) is the cut's length in seconds, BYOC_LAB_CUT_MODE
# reject or drop, BYOC_LAB_HEAL (240) how long S1 and S2 may take to answer
# after the cut. Calls through B during the cut are notes, not checks:
# what a gateway serves while cut off is Phase 3 item 6's.
check_podcut() {
  local cut="${BYOC_LAB_CUT:-90}" how="${BYOC_LAB_CUT_MODE:-reject}" heal="${BYOC_LAB_HEAL:-240}"
  local s1 s2 id mark out rc u1 u2 lease l2 lease_s expect lo hi t0 t_heal end live1 max1=0 reads=0 fails=0
  local ended="" end_at="" s2_bad="" asked=0 back1="" back2="" new1="" during way
  if [[ "$(b_mode)" != pod ]]; then
    step 1 "podcut: cell B runs in pod mode" "B is a $(b_mode) install: run up with BYOC_LAB_INSTALL=pod"
    return 0
  fi
  case "$how" in reject | drop) ;; *) die "BYOC_LAB_CUT_MODE is reject or drop, got $how" ;; esac
  mark="podcut-$RANDOM$RANDOM"
  s1="$(create ',"failover":{"policy":"recreate"}')" || { step 1 "podcut: a recreate-policy sandbox (S1)" "$s1"; return 0; }
  podcut_ids="$s1"
  echo "$podcut_ids" >"$sd/podcut-sandboxes"
  if ! s2="$(create)"; then
    step 1 "podcut: a sandbox with no policy (S2)" "$s2"
    podcut_end
    return 0
  fi
  podcut_ids="$s1 $s2"
  echo "$podcut_ids" >"$sd/podcut-sandboxes"
  rc=0
  for id in "$s1" "$s2"; do
    out="$(run "$id" "echo $mark >/tmp/podcut-mark && echo marked-\$((40+2))")"
    grep -q marked-42 <<<"$out" || rc=1
  done
  step "$rc" "podcut: S1 ($s1, failover recreate) and S2 ($s2, no policy) made and given a file through a B gateway" "$out"
  out="$(sb_pods "$s1" "$s2" || true)"
  u1="$(field id "$s1" 2 "$out")" lease="$(field id "$s1" 4 "$out")"
  u2="$(field id "$s2" 2 "$out")" l2="$(field id "$s2" 4 "$out")"
  rc=0
  [[ -n "$u1" && -n "$u2" && "$lease" =~ ^[0-9]+$ && "$l2" == - ]] || rc=1
  step "$rc" "podcut: S1's pod holds a lease and S2's pod none" "S1 pod ${u1:-none} lease ${lease:-none} ms; S2 pod ${u2:-none} lease ${l2:-none}"
  if [[ "$rc" != 0 ]]; then
    podcut_end
    return 0
  fi
  rc=0
  [[ "$lease" == 60000 ]] || rc=1
  step "$rc" "podcut: the lease is the remote cell's 60 s (half its 120 s dead-owner grace)" "$lease ms"
  lease_s=$((lease / 1000))
  lo=$((lease_s * 3 / 4)) hi=$((lease_s + lease_s / 10 + 2))
  if ((cut * 3 <= lease_s)); then
    expect=survive
  elif ((cut >= lease_s + 5)); then
    expect=end
  else
    expect=either
  fi

  cut_on "$how" || { step 1 "podcut: the cut goes on B's nodes"; cut_off || true; podcut_end; return 0; }
  t0=$SECONDS
  # B's way to A: the link's forwarder, or in proxy mode the proxy.
  if [[ "$(b_egress)" == proxy ]]; then
    out="$(probe "$(node_ip "$proxy_name")" "$proxy_port")" way="the proxy on $proxy_port"
  else
    out="$(probe "$(node_ip byoc-edge-link)" 443)" way="A's link on 443"
  fi
  rc=0
  grep -q ' no$' <<<"$out" || rc=1
  step "$rc" "podcut: with the cut on ($how), a pod in B no longer reaches $way" "$(tr '\n' ' ' <<<"$out")"
  while ((SECONDS - t0 < cut)); do
    if out="$(sb_pods "$s1" "$s2")" && [[ "$(tail -n 1 <<<"$out")" == "read ok" ]]; then
      reads=$((reads + 1))
      live1="$(awk -v v="$s1" '$1 == v && $3 == "live"' <<<"$out" | wc -l | tr -d ' ')"
      ((live1 <= max1)) || max1="$live1"
      if [[ -z "$end_at" ]]; then
        if [[ -z "$(field uid "$u1" 3 "$out")" ]]; then
          ended=gone end_at=$((SECONDS - t0))
        elif [[ "$(field uid "$u1" 3 "$out")" != live ]]; then
          ended="$(field uid "$u1" 3 "$out") $(field uid "$u1" 5 "$out") $(field uid "$u1" 6 "$out")" end_at=$((SECONDS - t0))
        fi
      fi
      if [[ -z "$s2_bad" && "$(field uid "$u2" 3 "$out")" != live ]]; then
        s2_bad="its pod ${u2} is $(field uid "$u2" 3 "$out" | grep . || echo gone) $((SECONDS - t0)) s into the cut"
      fi
    else
      fails=$((fails + 1))
    fi
    # Once, 10 s in: well before S1's lease could run out, so its bounded
    # wait never hides S1's end from the reads above.
    if ((asked == 0 && SECONDS - t0 >= 10)); then
      asked=1 end=$SECONDS
      during="$(api_max=15 run "$s2" "echo during-\$((40+2))")"
      if grep -q during-42 <<<"$during"; then during="during-42"; else during="$(printf '%s' "${during:-nothing}" | cut -c1-160)"; fi
      note "podcut: an exec on S2 through a B gateway $((end - t0)) s into the cut answered in $((SECONDS - end)) s: $during"
    fi
    sleep 1
  done
  rc=0
  cut_off || rc=1
  t_heal=$SECONDS
  step "$rc" "podcut: the cut is off again after $((t_heal - t0)) s" "$([[ "$rc" == 0 ]] || echo "rules left on B's nodes: run lab.sh $sd uncut")"

  case "$expect" in
    end)
      rc=0
      [[ "$ended" == "ended 75 aerolvm:"* ]] && ((end_at >= lo && end_at <= hi)) || rc=1
      step "$rc" "podcut: S1's pod ended by its lease (exit 75, toolboxd's aerolvm: message) $lo-$hi s into a $cut s cut" "${ended:-it did not end}${end_at:+, $end_at s into the cut}"
      ;;
    survive)
      rc=0
      [[ -z "$end_at" ]] || rc=1
      step "$rc" "podcut: S1's pod lived through a $cut s cut (a third of its lease or less)" "${ended:-no end}${end_at:+, $end_at s into the cut}"
      ;;
    either)
      note "podcut: a $cut s cut sits between a third of the lease and the lease plus 5 s: S1's pod ${ended:-did not end}${end_at:+, $end_at s into the cut}"
      ;;
  esac
  rc=0
  [[ -z "$s2_bad" ]] || rc=1
  step "$rc" "podcut: S2's pod ran through the cut (the same UID, no end)" "${s2_bad:-pod $u2}"

  # After the cut: each answers again within BYOC_LAB_HEAL. S1's word says
  # whether its file is there (kept) or not (fresh); the shell works it out,
  # so the answer is not the command.
  end=$((SECONDS + heal))
  while ((SECONDS < end)) && [[ -z "$back1" || -z "$back2" ]]; do
    if out="$(sb_pods "$s1")" && [[ "$(tail -n 1 <<<"$out")" == "read ok" ]]; then
      live1="$(awk -v v="$s1" '$1 == v && $3 == "live"' <<<"$out" | wc -l | tr -d ' ')"
      ((live1 <= max1)) || max1="$live1"
    fi
    if [[ -z "$back2" ]]; then
      out="$(api_max=20 run "$s2" 'cat /tmp/podcut-mark')"
      [[ "$out" == *"$mark"* ]] && back2=$((SECONDS - t_heal))
    fi
    if [[ -z "$back1" ]]; then
      out="$(api_max=20 run "$s1" "test -e /tmp/podcut-mark && echo kept-\$((40+2)) || echo fresh-\$((40+2))")"
      case "$out" in
        *fresh-42*) back1="fresh $((SECONDS - t_heal))" ;;
        *kept-42*) back1="kept $((SECONDS - t_heal))" ;;
      esac
    fi
    [[ -n "$back1" && -n "$back2" ]] || sleep 3
  done
  out="$(sb_pods "$s1" || true)"
  new1="$(field id "$s1" 2 "$out")"
  rc=0
  case "$expect" in
    end)
      [[ "$back1" == fresh* && -n "$new1" && "$new1" != "$u1" ]] || rc=1
      step "$rc" "podcut: after the cut S1 answers under its ID again, fresh from its image, from a new pod" "${back1:-no answer in $heal s}${back1:+ s after the cut}; pod ${new1:-none} (was $u1)"
      ;;
    survive)
      [[ "$back1" == kept* && "$new1" == "$u1" ]] || rc=1
      step "$rc" "podcut: after a short cut S1 answers with its file, from the same pod" "${back1:-no answer in $heal s}${back1:+ s after the cut}; pod ${new1:-none} (was $u1)"
      ;;
    either)
      note "podcut: after the cut S1 answered ${back1:-nothing in $heal s}${back1:+ s after the cut}, from pod ${new1:-none} (was $u1)"
      ;;
  esac
  rc=0
  [[ -n "$back2" && "$(field id "$s2" 2 "$(sb_pods "$s2" || true)")" == "$u2" ]] || rc=1
  step "$rc" "podcut: after the cut S2 answers with its file, from the same pod" "${back2:-no answer in $heal s}${back2:+ s after the cut}"
  rc=0
  ((max1 <= 1)) || rc=1
  step "$rc" "podcut: never two live pods for S1 at once" "at most $max1; $reads reads in the cut, one a second, $fails failed"
  echo "MEASURE podcut ($how, $cut s cut, lease $lease_s s): S1 ${ended:-did not end}${end_at:+ at $end_at s}; after the cut S1 ${back1:-no answer}, S2 ${back2:-no answer} s" | tee -a "$report"
  podcut_end
}

# podcut_end: S1 and S2 go when podcut ends, on every path (a signal too:
# on_exit), unless BYOC_LAB_KEEP=1 asks to keep them, so that after a
# FAIL row someone can read S1, look at its ended pod or try a start on
# it. Kept, their IDs go in a NOTE; down removes them with the cluster.
podcut_end() {
  local id s1 s2
  [[ -n "$podcut_ids" ]] || return 0
  if [[ "${BYOC_LAB_KEEP:-0}" == 1 ]]; then
    read -r s1 s2 <<<"$podcut_ids"
    note "podcut: kept S1 ($s1)${s2:+ and S2 ($s2)}, as BYOC_LAB_KEEP=1 asks; down removes them"
  else
    for id in $podcut_ids; do api b DELETE "/sandboxes/$id" >/dev/null || true; done
    rm -f "$sd/podcut-sandboxes"
  fi
  podcut_ids=""
}

# agentcut (#2249): what pod mode does when a worker's own sandboxd is down
# longer than the pod lease, as on an upgrade whose pull step was skipped
# (the agent is down while its image downloads) or a new version that
# crash-loops. S1 has failover.policy recreate, so its pod holds a lease
# (60 s on a remote cell) only its worker renews; S2 has no policy. Both
# are given a file. Up to three creates put S2 on S1's worker; otherwise a
# NOTE says it runs on the other one.
#
# The step stops B's operator (so it does not put the image back), then
# sets the agent container of S1's worker pod to an image that cannot be
# pulled: the kubelet stops the agent, as an upgrade's restart does, and
# cannot start it again. After BYOC_LAB_AGENT_DOWN seconds (90: past the
# lease, short of the 120 s dead-owner grace and restart window, so the
# leader keeps S1 on this worker) it puts the image back and starts the
# operator again. The agent's own start adds to the down time, so the top
# is 90 s: 30 s are left for it before the grace runs out. Past the grace
# the leader may make S1 again on another worker, and the counter check
# fails (it never passes falsely). What is left out (a killed run) agentback puts back.
#   - S1's pod ends by its lease (exit 75, toolboxd's aerolvm: message)
#     while the agent is down;
#   - once the agent is back, S1 answers under its ID again within
#     BYOC_LAB_HEAL (240 s), fresh from its image (no file), from a new pod,
#     and the API shows it started with reason failover. The worker never
#     saw the pod's end: its reconcile reads it off the pod. Before #2249 it
#     recorded "reconcile" and S1 stayed stopped;
#   - S2 runs through it: the same pod, its file kept;
#   - never two live pods for S1 at once (one read a second);
#   - the new agent counts one pod lease end and one started lease restart
#     (aerolvm_cluster_pod_lease_ends_total, ..._restarts_total).
check_agentcut() {
  local down="${BYOC_LAB_AGENT_DOWN:-90}" heal="${BYOC_LAB_HEAL:-240}"
  local s1 s2 id mark out rc u1 u2 lease l2 worker w2 img op n t0 t_up end live1 max1=0 reads=0 fails=0 tries
  local ended="" end_at="" s2_bad="" back1="" back2="" new1="" state
  local bad="aerolvm-agentcut.invalid/aerolvm:never"
  if [[ "$(b_mode)" != pod ]]; then
    step 1 "agentcut: cell B runs in pod mode" "B is a $(b_mode) install: run up with BYOC_LAB_INSTALL=pod"
    return 0
  fi
  ((down >= 70 && down <= 90)) || die "BYOC_LAB_AGENT_DOWN is 70-90 s (past the 60 s lease, with 30 s left for the agent's start before the 120 s grace), got $down"
  [[ ! -e "$sd/agentcut.on" ]] || die "an agentcut is running on this state folder, or a killed one left an agent down: if none runs, run lab.sh $sd agentback"
  mark="agentcut-$RANDOM$RANDOM"
  s1="$(create ',"failover":{"policy":"recreate"}')" || { step 1 "agentcut: a recreate-policy sandbox (S1)" "$s1"; return 0; }
  worker="$(sb_worker "$s1")"
  for tries in 1 2 3; do
    if ! s2="$(create)"; then
      step 1 "agentcut: a sandbox with no policy (S2)" "$s2"
      api b DELETE "/sandboxes/$s1" >/dev/null || true
      return 0
    fi
    w2="$(sb_worker "$s2")"
    [[ "$w2" == "$worker" || "$tries" == 3 ]] && break
    api b DELETE "/sandboxes/$s2" >/dev/null || true
  done
  [[ "$w2" == "$worker" ]] || note "agentcut: S2 is on ${w2:-no worker}, not S1's worker ${worker:-none}, after 3 creates: its check shows only that the other worker's sandboxes run on"
  rc=0
  for id in "$s1" "$s2"; do
    out="$(run "$id" "echo $mark >/tmp/agentcut-mark && echo marked-\$((40+2))")"
    grep -q marked-42 <<<"$out" || rc=1
  done
  step "$rc" "agentcut: S1 ($s1, failover recreate) and S2 ($s2, no policy) made on worker ${worker:-none} and given a file" "$out"
  out="$(sb_pods "$s1" "$s2" || true)"
  u1="$(field id "$s1" 2 "$out")" lease="$(field id "$s1" 4 "$out")"
  u2="$(field id "$s2" 2 "$out")" l2="$(field id "$s2" 4 "$out")"
  img="$(kb -n "$WNS" get pod "$worker" -o jsonpath='{.spec.containers[?(@.name=="agent")].image}' 2>/dev/null || true)"
  op="$(kb -n "$NS" get deploy -l app.kubernetes.io/component=operator -o name 2>/dev/null | head -n 1)"
  n="$(kb -n "$NS" get "$op" -o jsonpath='{.spec.replicas}' 2>/dev/null || true)"
  rc=0
  [[ -n "$u1" && -n "$u2" && "$lease" == 60000 && "$l2" == - && -n "$img" && -n "$op" && "$n" =~ ^[1-9][0-9]*$ ]] || rc=1
  step "$rc" "agentcut: S1's pod holds the 60 s lease, S2's pod none; the worker pod's agent image and B's operator are known" \
    "S1 pod ${u1:-none} lease ${lease:-none} ms; S2 pod ${u2:-none} lease ${l2:-none}; worker ${worker:-none} agent ${img:-none}; ${op:-no operator} x${n:-?}"
  if [[ "$rc" != 0 ]]; then
    for id in "$s1" "$s2"; do api b DELETE "/sandboxes/$id" >/dev/null || true; done
    return 0
  fi

  # What agentback puts back, written before anything is taken away.
  agent_taken "$worker" "$img" "$op" "$n"
  rc=0
  kb -n "$NS" scale "$op" --replicas=0 >/dev/null || rc=1
  end=$((SECONDS + 90))
  while ((rc == 0)) && [[ -n "$(kb -n "$NS" get pods -l app.kubernetes.io/component=operator -o name 2>/dev/null || echo unread)" ]]; do
    ((SECONDS < end)) || { rc=1; break; }
    sleep 2
  done
  ((rc != 0)) || kb -n "$WNS" patch pod "$worker" -p '{"spec":{"containers":[{"name":"agent","image":"'"$bad"'"}]}}' >/dev/null || rc=1
  # The agent is down once its container no longer runs.
  end=$((SECONDS + 60)) state=""
  while ((rc == 0 && SECONDS < end)); do
    state="$(agent_state "$worker")"
    [[ "$state" == running* ]] || break
    sleep 1
  done
  t0=$SECONDS
  [[ "$rc" == 0 && -n "$state" && "$state" != running* ]] || rc=1
  step "$rc" "agentcut: B's operator stopped and $worker's agent down (an image it cannot pull)" "agent ${state:-unknown}"
  if [[ "$rc" != 0 ]]; then
    agent_back || true
    for id in "$s1" "$s2"; do api b DELETE "/sandboxes/$id" >/dev/null || true; done
    return 0
  fi
  while ((SECONDS - t0 < down)); do
    if out="$(sb_pods "$s1" "$s2")" && [[ "$(tail -n 1 <<<"$out")" == "read ok" ]]; then
      reads=$((reads + 1))
      live1="$(awk -v v="$s1" '$1 == v && $3 == "live"' <<<"$out" | wc -l | tr -d ' ')"
      ((live1 <= max1)) || max1="$live1"
      if [[ -z "$end_at" ]]; then
        if [[ -z "$(field uid "$u1" 3 "$out")" ]]; then
          ended=gone end_at=$((SECONDS - t0))
        elif [[ "$(field uid "$u1" 3 "$out")" != live ]]; then
          ended="$(field uid "$u1" 3 "$out") $(field uid "$u1" 5 "$out") $(field uid "$u1" 6 "$out")" end_at=$((SECONDS - t0))
        fi
      fi
      if [[ -z "$s2_bad" && "$(field uid "$u2" 3 "$out")" != live ]]; then
        s2_bad="its pod ${u2} is $(field uid "$u2" 3 "$out" | grep . || echo gone) $((SECONDS - t0)) s after the agent stopped"
      fi
    else
      fails=$((fails + 1))
    fi
    sleep 1
  done
  state="$(agent_state "$worker")"
  rc=0
  agent_back || rc=1
  t_up=$SECONDS
  step "$rc" "agentcut: after $((t_up - t0)) s the agent's image and B's operator are back" "the agent was ${state:-unknown}$([[ "$rc" == 0 ]] || echo "; run lab.sh $sd agentback")"
  rc=0
  [[ "$ended" == "ended 75 aerolvm:"* ]] || rc=1
  step "$rc" "agentcut: S1's pod ended by its lease (exit 75, toolboxd's aerolvm: message) while the agent was down" "${ended:-it did not end}${end_at:+, $end_at s after the agent stopped}"
  rc=0
  [[ -z "$s2_bad" ]] || rc=1
  step "$rc" "agentcut: S2's pod ran through it (the same UID, no end)" "${s2_bad:-pod $u2}"
  end=$((SECONDS + 120)) state=""
  while ((SECONDS < end)); do
    state="$(agent_state "$worker")"
    [[ "$state" == "running ready" ]] && break
    sleep 2
  done
  rc=0
  [[ "$state" == "running ready" ]] || rc=1
  step "$rc" "agentcut: $worker's agent runs and is ready again, $((SECONDS - t_up)) s after its image came back" "agent ${state:-unknown}"

  end=$((SECONDS + heal))
  while ((SECONDS < end)) && [[ -z "$back1" || -z "$back2" ]]; do
    if out="$(sb_pods "$s1")" && [[ "$(tail -n 1 <<<"$out")" == "read ok" ]]; then
      live1="$(awk -v v="$s1" '$1 == v && $3 == "live"' <<<"$out" | wc -l | tr -d ' ')"
      ((live1 <= max1)) || max1="$live1"
    fi
    if [[ -z "$back2" ]]; then
      out="$(api_max=20 run "$s2" 'cat /tmp/agentcut-mark')"
      [[ "$out" == *"$mark"* ]] && back2=$((SECONDS - t_up))
    fi
    if [[ -z "$back1" ]]; then
      out="$(api_max=20 run "$s1" "test -e /tmp/agentcut-mark && echo kept-\$((40+2)) || echo fresh-\$((40+2))")"
      case "$out" in
        *fresh-42*) back1="fresh $((SECONDS - t_up))" ;;
        *kept-42*) back1="kept $((SECONDS - t_up))" ;;
      esac
    fi
    [[ -n "$back1" && -n "$back2" ]] || sleep 3
  done
  out="$(sb_pods "$s1" || true)"
  new1="$(field id "$s1" 2 "$out")"
  rc=0
  [[ "$back1" == fresh* && -n "$new1" && "$new1" != "$u1" ]] || rc=1
  step "$rc" "agentcut: S1 answers under its ID again, fresh from its image, from a new pod" "${back1:-no answer in $heal s}${back1:+ s after the image came back}; pod ${new1:-none} (was $u1)"
  out="$(api b GET "/sandboxes/$s1" | j "str(d.get('status'))+' '+str(d.get('status_reason') or '-')" 2>/dev/null || true)"
  rc=0
  [[ "$out" == "started failover" ]] || rc=1
  step "$rc" "agentcut: the API shows S1 started with reason failover" "${out:-no answer}"
  rc=0
  [[ -n "$back2" && "$(field id "$s2" 2 "$(sb_pods "$s2" || true)")" == "$u2" ]] || rc=1
  step "$rc" "agentcut: S2 answers with its file, from the same pod" "${back2:-no answer in $heal s}${back2:+ s after the image came back}"
  rc=0
  ((max1 <= 1)) || rc=1
  step "$rc" "agentcut: never two live pods for S1 at once" "at most $max1; $reads reads while the agent was down, one a second, $fails failed"
  out="$(pod_vars "$WNS" "$worker" | python3 -c 'import json,sys
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(0)
r = d.get("aerolvm_cluster_pod_lease_restarts_total") or {}
print(d.get("aerolvm_cluster_pod_lease_ends_total", "-"), json.dumps(r, sort_keys=True, separators=(",", ":")))' 2>/dev/null || true)"
  rc=0
  [[ "${out%% *}" == 1 && "$out" == *'"started":1'* ]] || rc=1
  step "$rc" "agentcut: the new agent counts one pod lease end and one started lease restart" "ends restarts: ${out:-no counters}"
  echo "MEASURE agentcut ($down s down, lease $((lease / 1000)) s): S1 ${ended:-did not end}${end_at:+ at $end_at s}; after the image came back S1 ${back1:-no answer}, S2 ${back2:-no answer} s" | tee -a "$report"
  for id in "$s1" "$s2"; do api b DELETE "/sandboxes/$id" >/dev/null || true; done
}

# sb_worker <id>: the worker (aerolvm.io/node) of the sandbox's pod not
# being deleted; its pod in $WNS has the same name.
sb_worker() {
  kb -n "$SNS" get pods -o json --request-timeout=10s 2>/dev/null | python3 -c '
import json, sys
try:
    items = json.load(sys.stdin)["items"]
except Exception:
    sys.exit(0)
for p in items:
    m = p["metadata"]
    if m.get("annotations", {}).get("aerolvm.io/sandbox-id") == sys.argv[1] and not m.get("deletionTimestamp"):
        print(m.get("labels", {}).get("aerolvm.io/node", ""))
        break' "$1"
}

# agent_state <worker>: the worker pod's agent container, as "running
# ready", "running" or "waiting <reason>"; empty when the pod cannot be read.
agent_state() {
  kb -n "$WNS" get pod "$1" -o json --request-timeout=10s 2>/dev/null | python3 -c '
import json, sys
try:
    s = json.load(sys.stdin).get("status", {})
except Exception:
    sys.exit(0)
for c in s.get("containerStatuses", []):
    if c["name"] != "agent":
        continue
    st = c.get("state", {})
    if "running" in st:
        print("running ready" if c.get("ready") else "running")
    elif "waiting" in st:
        print("waiting", st["waiting"].get("reason", "-"))
    else:
        print("terminated", st.get("terminated", {}).get("reason", "-"))'
}

# agent_taken <worker pod> <agent image> <operator> <replicas>: notes
# what agentcut is about to take away, for agent_back, in
# <state-dir>/agentcut.on, and that this process took it (agent_mine), so
# its EXIT trap puts it back and no other lab.sh's does.
agent_taken() {
  echo "$*" >"$sd/agentcut.on"
  agent_mine=1
}

# agent_back: puts back what agentcut took away, read from
# <state-dir>/agentcut.on: the worker pod's agent image, then B's operator
# at its replicas. Safe to run with nothing taken away.
agent_back() {
  local worker img op n rc=0
  [[ -e "$sd/agentcut.on" ]] || return 0
  read -r worker img op n <"$sd/agentcut.on"
  kb -n "$WNS" patch pod "$worker" -p '{"spec":{"containers":[{"name":"agent","image":"'"$img"'"}]}}' >/dev/null || rc=1
  kb -n "$NS" scale "$op" --replicas="$n" >/dev/null || rc=1
  ((rc == 0)) || return 1
  rm -f "$sd/agentcut.on"
  agent_mine=""
}

# down: both kind clusters and the forwarders, but only what this state
# folder made: a cluster whose owner id is another folder's, or cannot be
# read, is kept, and so are the forwarders when cell A is (they are A's
# run's). Several runs share one machine, so down never deletes a cluster
# it cannot show is this folder's. A cluster with no owner id (made
# before the lab kept one) goes, as it always did.
down() {
  local c n mine theirs keep_a=0 unread=0
  mine="$(cat "$sd/owner-id" 2>/dev/null || true)"
  rm -f "$sd/auth-a" "$sd/auth-b" "$sd/auth-b.new" "$sd/podcut-sandboxes"
  for c in "$A" "$B"; do
    kind get clusters 2>/dev/null | grep -qx "$c" || continue
    if ! theirs="$(owner_of "$c")"; then
      echo "lab.sh: kept kind cluster $c: could not read its owner id (its API did not answer). Run down again in a minute; if it is this folder's and its API never answers, kind delete cluster --name $c" >&2
      [[ "$c" == "$A" ]] && keep_a=1
      unread=1
      continue
    fi
    if [[ -n "$theirs" && "$theirs" != "$mine" ]]; then
      echo "lab.sh: kept kind cluster $c: the state folder with owner id $theirs made it, not this one ($sd)" >&2
      [[ "$c" == "$A" ]] && keep_a=1
      continue
    fi
    kind delete cluster --name "$c"
  done
  ((keep_a)) || for n in byoc-edge-link byoc-edge-join byoc-edge-api "$proxy_name"; do docker rm -f "$n" >/dev/null 2>&1 || true; done
  # A cluster it could not read may be this folder's: down did not finish,
  # and a script that runs down then up must not go on as if it had.
  ((unread == 0))
}

# Sourced with a state folder and no step: the functions only.
if [[ $# -eq 0 ]] && (return 0 2>/dev/null); then return 0; fi
for s in "$@"; do
  case "$s" in
    up) up ;;
    check) check_only443; check_members; check_create_exec; check_tokens; check_failover; check_drain; check_previews; check_abandoned; check_signin; check_signin_pending; check_cli_signin ;;
    only443) check_only443 ;;
    onlyproxy) check_onlyproxy ;;
    members) check_members ;;
    create-exec) check_create_exec ;;
    tokens) check_tokens ;;
    failover) check_failover ;;
    drain) check_drain ;;
    previews) check_previews ;;
    abandoned) check_abandoned ;;
    signin) check_signin ;;
    signin-pending) check_signin_pending ;;
    cli-signin) check_cli_signin ;;
    logs) logs ;;
    upgrade) check_upgrade ;;
    netem) netem ;;
    latency) check_latency ;;
    podcut) check_podcut ;;
    uncut) cut_off || die "a podcut rule is still on one of B's nodes" ;;
    agentcut) check_agentcut ;;
    agentback) agent_back || die "agentcut's worker image or B's operator is not back yet: see $sd/agentcut.on" ;;
    down) down ;;
    *) usage ;;
  esac
done
exit "$failed"
