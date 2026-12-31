#!/usr/bin/env bash
# cluster.sh: bring a throwaway Phase 0 EKS cluster up or down
# (plans/kubernetes-v2-phase0.md, step H0).
#
#   cluster.sh up   <name> [--ttl 3h] [--ami AL2023_x86_64_STANDARD|BOTTLEROCKET_x86_64]
#                          [--type m7i.xlarge] [--workers 1] [--version 1.36]
#                          [--release 1.36.5-20261031] [--karpenter]
#                          [--zones 2] [--system 1] [--system-type t3.medium]
#                          [--imds-hop-limit 1] [--ebs-csi] [--ecr aerolvm,aerolvm-runtime]
#                          [--network-policy] [--bank-drills] [--teardown]
#                          [--nitro 1] [--nitro-type m7i.xlarge] [--nitro-pool 6G@0]
#                          [--auto-mode]
#   cluster.sh down <name>
#   cluster.sh kubeconfig <name>      # prints the kubeconfig path
#   cluster.sh allow-ip <name>        # let this machine's current address in
#
# Each run keeps its Terraform state in .state/<name>/ (git-ignored), so two
# runs never share state, and `down` removes exactly what `up` made. `up`
# tags everything with an aerol:ttl, and reap.sh deletes clusters past it if
# a run dies before `down`.
#
# --workers 0 makes no worker node group (Karpenter makes every worker
# machine). --bank-drills adds terraform/bank.tf (eks-bank.sh): IRSA, the
# audit buckets and their role, the load balancer controller's role.
# --teardown has AWS itself tear the compute down at the TTL
# (terraform/teardown.tf), so a dead laptop cannot leave it running.
# --nitro N adds a node group of N machines launched with Nitro Enclaves on,
# for Firecracker on Nitro (terraform/nitro.tf); --nitro-pool is each one's
# Nitro memory pool.
# --auto-mode makes an EKS Auto Mode cluster with no node group at all (M4's
# pod-mode proof, m4/m4-eks.sh): its machines come from the NodeClass and
# NodePool the run applies after up. It takes no --workers above 0,
# --system, --karpenter, --nitro above 0, --ebs-csi, --network-policy or
# --bank-drills: Auto Mode brings its own disks and network policy. down
# deletes the run's NodePools and NodeClasses first, so EKS ends their
# machines and instance profiles before the cluster goes.
#
# EKS Auto Mode's disks and network interfaces are left out of a filtered
# EC2 list unless the call asks for them (--include-managed-resources).
# AWS CLI 2.34.35 is the first that can; the version check is the same
# floor as leak-check.sh and reap.sh. An older or unreadable CLI keeps
# today's unmanaged cleanup: the flag is omitted, never passed to a CLI
# that would reject it and empty those lists.
#
# Once the cluster is made, `up` waits until every address its API name
# resolves to has answered from this machine three rounds in a row
# (wait_api_reachable) before the first kubectl or Helm call, and fails if
# that never happens: CLUSTER_API_WAIT seconds (600), a round every
# CLUSTER_API_ROUND (15, at least 1). It fails at once when the API no
# longer allows this machine's address.
#
# A terraform apply that fails because an AWS request got no answer, for a
# network error that may not come again (tf_apply: no such host, i/o
# timeout, connection reset, TLS handshake timeout), runs once more,
# CLUSTER_APPLY_RETRY_WAIT seconds (30) later, and says so. Terraform keeps
# its state, so the second apply makes only what the first did not. Any
# other failure, a second one, a state with a tainted resource, or Ctrl-C
# stops up as before.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TF_DIR="$HERE/terraform"
# helm_fetch: a chart fetch with no registry credentials and a time limit.
# shellcheck source=helm-fetch.sh
source "$HERE/helm-fetch.sh"
KARPENTER_VERSION=1.15.1

die() { echo "cluster.sh: $*" >&2; exit 1; }

usage() { sed -n '2,17p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2; }

# ttl_from_now turns "3h" or "90m" into an RFC 3339 UTC time. macOS date and
# GNU date spell the offset differently.
ttl_from_now() {
  local d="$1" n unit
  n="${d%[hm]}"; unit="${d: -1}"
  [[ "$n" =~ ^[0-9]+$ && ( "$unit" == h || "$unit" == m ) ]] || die "--ttl wants a number and h or m, got $d"
  if date -u -v+1H >/dev/null 2>&1; then
    [[ "$unit" == h ]] && date -u -v+"${n}"H +%Y-%m-%dT%H:%M:%SZ || date -u -v+"${n}"M +%Y-%m-%dT%H:%M:%SZ
  else
    [[ "$unit" == h ]] && date -u -d "+${n} hours" +%Y-%m-%dT%H:%M:%SZ || date -u -d "+${n} minutes" +%Y-%m-%dT%H:%M:%SZ
  fi
}

state_dir() { echo "$HERE/.state/$1"; }

# region_only: these runs are us-east-1 only (prices, account checks, the
# Terraform variable's validation). run.tfvars.json pins it, so a
# TF_VAR_region set in the shell can never point a destroy elsewhere.
region_only() {
  [[ -z "${TF_VAR_region:-}" || "${TF_VAR_region}" == us-east-1 ]] ||
    die "TF_VAR_region=$TF_VAR_region: these runs are us-east-1 only; unset it"
}

# same_account <run.tfvars.json>: this machine's AWS credentials are the
# account the run was made in (an older run that recorded none is let
# through, with a warning).
same_account() {
  local want got
  want="$(jq -r '.aws_account // ""' "$1")"
  if [[ -z "$want" ]]; then
    echo "down: $1 names no AWS account (made before cluster.sh recorded one); not checked" >&2
    return 0
  fi
  got="$(aws sts get-caller-identity --query Account --output text 2>/dev/null || true)"
  [[ "$got" == "$want" ]] || die "this machine's AWS credentials are for account \"$got\"; the run was made in $want. Nothing was changed"
}

# --- the cluster API, from this machine ------------------------------------
# bank-1's first run stopped 17 minutes in: of the two addresses the new
# cluster's API name resolved to, one never answered from the run's machine,
# and the Karpenter install, the first call, timed out on it. kubectl and
# Helm pick an address per connection, so one dead address fails calls at
# random for the whole run. So before the first call every address must
# answer: a TCP connect to 443, then /version with the run's kubeconfig,
# through that address, IPv4 and IPv6 alike.
#
# One clean round is not enough: the name need not hand out every address
# in every answer. The name is resolved again each round, every address
# seen since the streak began is probed, and up goes on only after
# api_clean clean rounds in a row in which no new address appeared. Any
# address that does not answer starts the streak over. Every round is
# logged.
api_wait="${CLUSTER_API_WAIT:-600}"
api_round="${CLUSTER_API_ROUND:-15}"
api_clean=3

# check_api_settings: whole seconds, a round of at least one second, and a
# wait with room for api_clean rounds.
check_api_settings() {
  [[ "$api_wait" =~ ^(0|[1-9][0-9]*)$ && "$api_round" =~ ^(0|[1-9][0-9]*)$ ]] ||
    die "CLUSTER_API_WAIT and CLUSTER_API_ROUND want whole seconds"
  (( api_round >= 1 )) || die "CLUSTER_API_ROUND must be at least 1 second"
  (( api_wait >= (api_clean - 1) * api_round )) ||
    die "CLUSTER_API_WAIT (${api_wait}s) must leave room for $api_clean rounds of CLUSTER_API_ROUND (${api_round}s): at least $(( (api_clean - 1) * api_round ))s"
}

# tcp_open <address> <port>: a TCP connect within 5 s. macOS's nc bounds
# the connect only with -G; -w alone waits out the system's ~75 s. nc -h
# exits 1 there, so its text is read whole, never through a pipe that
# pipefail would fail.
tcp_open() {
  local help; help="$(nc -h 2>&1 || true)"
  if [[ "$help" == *"-G conntimo"* ]]; then
    nc -z -G 5 -w 5 "$1" "$2"
  else
    nc -z -w 5 "$1" "$2"
  fi
}

# api_addresses <host>: the name's IPv4 and IPv6 addresses, one a line (dig
# prints a CNAME's target first; that is no address).
api_addresses() {
  { dig +short A "$1" 2>/dev/null | grep -E '^[0-9]+(\.[0-9]+){3}$' || true
    dig +short AAAA "$1" 2>/dev/null | grep -E '^[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*$' || true; } | sort -u
}

# api_answers <kubeconfig> <host> <address>: the API answers /version
# through that one address, with the run's credentials and CA. Prints why
# not.
api_answers() {
  local url="https://$3"
  [[ "$3" == *:* ]] && url="https://[$3]"
  tcp_open "$3" 443 >/dev/null 2>&1 || { echo "no TCP connect on 443"; return 1; }
  kubectl --kubeconfig "$1" --server "$url" --tls-server-name "$2" --request-timeout=10s \
    get --raw /version >/dev/null 2>&1 || { echo "no answer to /version"; return 1; }
}

# check_api_cidrs <allowed CIDRs, space-separated> <name>: fails up at once
# when this machine's address now is not one the API allows: every call
# would time out, and waiting would not change that. up allowed the address
# it started from; a connection's address can change (S3's sixth run).
check_api_cidrs() {
  local cidrs="$1" name="$2" ip c
  ip="$(curl -fsS --max-time 10 https://checkip.amazonaws.com 2>/dev/null | tr -d '[:space:]' || true)"
  if [[ ! "$ip" =~ ^[0-9]+(\.[0-9]+){3}$ ]]; then
    echo "up: could not learn this machine's public address again; the cluster API allows: ${cidrs:-nothing}" >&2
    return 0
  fi
  for c in $cidrs; do
    if [[ "$c" == "${ip}/32" || "$c" == 0.0.0.0/0 ]]; then
      echo "up: the cluster API allows this machine's address ${ip}/32" >&2
      return 0
    fi
  done
  die "this machine's address is now ${ip}/32, which the cluster API does not allow (it allows: ${cidrs:-nothing}); cluster.sh allow-ip $name adds it"
}

# wait_api_reachable <name> <state dir> <region>: returns once every address
# of the cluster API has answered api_clean rounds in a row; fails up after
# api_wait seconds otherwise.
wait_api_reachable() {
  local name="$1" sd="$2" region="$3" desc host cidrs
  desc="$(aws eks describe-cluster --region "$region" --name "$name" --output json)"
  host="$(jq -r '.cluster.endpoint // ""' <<<"$desc")"
  host="${host#https://}"; host="${host%%[:/]*}"
  [[ "$host" =~ ^[A-Za-z0-9.-]+$ ]] || die "could not read the cluster API's name for $name"
  cidrs="$(jq -r '.cluster.resourcesVpcConfig.publicAccessCidrs // [] | join(" ")' <<<"$desc")"
  check_api_cidrs "$cidrs" "$name"
  local deadline=$(( $(date +%s) + api_wait )) round=0 clean=0 seen="" ever=""
  local addrs a why grew answer missing dead
  while :; do
    round=$((round + 1)); answer=""; missing=""; dead=""; grew=0
    addrs="$(api_addresses "$host")"
    for a in $addrs; do
      ever=1
      [[ " $seen " == *" $a "* ]] || { seen="${seen:+$seen }$a"; grew=1; }
    done
    for a in $seen; do
      if why="$(api_answers "$sd/kubeconfig" "$host" "$a")"; then
        answer="$answer $a"
      else
        missing="$missing $a ($why)"; dead="$dead $a"
      fi
    done
    if [[ -z "$seen" || -n "$missing" ]]; then
      clean=0; seen=""
    elif (( grew )); then
      clean=1
    else
      clean=$((clean + 1))
    fi
    echo "up: cluster API $host, round $round: answers:${answer:- none}; does not answer:${missing:- none}; clean rounds in a row: $clean of $api_clean" >&2
    if (( clean >= api_clean )); then
      echo "up: every cluster API address answers from this machine, $api_clean rounds in a row:$answer"
      return 0
    fi
    (( $(date +%s) + api_round <= deadline )) || break
    sleep "$api_round"
  done
  [[ -n "$ever" ]] || die "the cluster API name $host resolves to no address from this machine (waited ${api_wait}s)"
  [[ -n "$dead" ]] || die "the cluster API did not answer $api_clean rounds in a row from this machine (waited ${api_wait}s, $round rounds; last answered:${answer:- none})"
  local d msg=""
  for d in $dead; do msg="${msg:+$msg; }the cluster API address $d does not answer from this machine"; done
  die "$msg (waited ${api_wait}s, $round rounds:$missing)"
}

tf() {
  local name="$1"; shift
  local sd; sd="$(state_dir "$name")"
  mkdir -p "$sd"
  # TF_DATA_DIR per run, so providers and the plan cache never cross runs.
  TF_DATA_DIR="$sd/.terraform" terraform -chdir="$TF_DIR" "$@"
}

# The errors of a terraform apply that a second try may not meet: the AWS
# SDK sent a request and got no answer at all (TF_NO_ANSWER), for one of
# TF_TRANSIENT's reasons. This machine's network failed; AWS refused
# nothing. Run m2e-1209a lost its whole run to one: its first apply's
# CloudWatch Logs log group failed with "StatusCode: 0, ..., request send
# failed, ...: dial tcp: lookup logs.us-east-1.amazonaws.com: no such
# host", and the kit tore everything down.
TF_NO_ANSWER='request send failed|StatusCode: 0'
TF_TRANSIENT='no such host|i/o timeout|connection reset|TLS handshake timeout'
apply_retry_wait="${CLUSTER_APPLY_RETRY_WAIT:-30}"

# tf_transient <errors file>: the TF_TRANSIENT phrase a failed apply's
# errors name when every one of them ("Error: " lines) is such a network
# error, with a TF_NO_ANSWER mark and a phrase; else nothing. One real
# error beside a network error stops up, as before: an AccessDenied would
# only come again, and "Failed to save state" means the state is stale, so
# a second apply would make again what the first made. A line Terraform
# wraps so that the mark or the phrase is on the next line does not match
# either, and stops up as before. Any real HTTP status from AWS on any line
# ("StatusCode: 4xx/5xx", say in a later line of one error that joins
# several) means AWS answered something, so it stops up too; and output
# with no "Error: " line at all (a crash log) is no network error.
tf_transient() {
  local all net hit
  ! grep -qE 'StatusCode: [1-9]' "$1" || return 0
  all="$(grep -cE 'Error: ' "$1" || true)"
  net="$(grep -E 'Error: ' "$1" | grep -E "$TF_NO_ANSWER" | grep -cE "$TF_TRANSIENT" || true)"
  (( all > 0 && all == net )) || return 0
  hit="$(grep -oE "$TF_TRANSIENT" "$1" || true)"
  echo "${hit%%$'\n'*}"
}

# tf_tainted <state file>: how many resources the state holds tainted: made,
# then failed while Terraform waited for them. A second apply would delete
# and make each again (an EKS cluster: a quarter of an hour, and its
# addresses change), so up does not retry over one. "?" when the state
# cannot be read: then up does not retry either.
tf_tainted() {
  [[ -s "$1" ]] || { echo 0; return 0; }
  jq '[.resources[]?.instances[]? | select(.status == "tainted")] | length' "$1" 2>/dev/null || echo "?"
}

# tf_apply <name> <apply args>: tf apply of the run's state
# ($sd/terraform.tfstate, which it names itself, so the state it applies is
# the one it reads for tainted resources), run once more,
# apply_retry_wait seconds later, when it failed with a transient network
# error (tf_transient) and left nothing tainted. Terraform keeps its state,
# so the second apply makes only what the first did not; an error a
# resource meets again stops it, as any failure did before.
#
# What a retry can still leave: a create sent before an "i/o timeout" or a
# "connection reset" may have been made by AWS with no answer back, so it
# is not in the state. A resource with a fixed name (the cluster, a role, a
# log group) is then "already there" on the second apply: a real error, and
# up stops as before. One with no unique name (the VPC, a subnet, the
# internet gateway, a route table) is made again, and the first is left
# outside the state. That is not new (any failed apply could leave one):
# it carries the run's aerol:* tags, so reap.sh and the leak check find it.
# "no such host" and a TLS handshake timeout fail before the request leaves,
# so they leave nothing.
#
# Its stderr goes to a file under the run's state folder, shown when the
# apply ends (Terraform prints its errors at the end), never through a
# pipe: Ctrl-C would end the pipe's reader too, and Terraform's next write
# would then end it (SIGPIPE), perhaps before it saved its state. Ctrl-C
# reaches Terraform, which stops in its own time and saves its state; the
# INT trap keeps up here until then, and up stops: it never applies again
# after Ctrl-C, nor after one during the wait.
tf_apply() {
  local name="$1"; shift
  local sd state errs try rc hit tainted stopped=0
  sd="$(state_dir "$name")"
  mkdir -p "$sd"
  state="$sd/terraform.tfstate"
  errs="$(mktemp "$sd/.apply-errors.XXXXXX")"
  trap 'stopped=1' INT
  for try in 1 2; do
    rc=0
    tf "$name" apply -state="$state" "$@" 2>"$errs" || rc=$?
    cat "$errs" >&2
    (( ! stopped )) || break
    if (( rc == 0 )); then trap - INT; rm -f "$errs"; return 0; fi
    hit="$(tf_transient "$errs")"
    tainted="$(tf_tainted "$state")"
    if (( try == 1 )) && [[ -n "$hit" && "$tainted" == 0 ]]; then
      echo "up: terraform apply failed with a network error that may not come again ($hit); Terraform keeps its state, so it applies once more in ${apply_retry_wait}s" >&2
      sleep "$apply_retry_wait" || true
      (( ! stopped )) || break
      continue
    fi
    if [[ -n "$hit" && "$tainted" == "?" ]]; then
      echo "up: terraform apply failed with a network error ($hit), but its state could not be read, so a second apply might make again what the first made; stopping" >&2
    elif [[ -n "$hit" && "$tainted" != 0 ]]; then
      echo "up: terraform apply failed with a network error ($hit), but its state holds $tainted tainted resource(s), which a second apply would delete and make again; stopping" >&2
    elif [[ -n "$hit" ]]; then
      echo "up: terraform apply failed again ($hit) after one more try; stopping" >&2
    fi
    trap - INT
    rm -f "$errs"
    return "$rc"
  done
  trap - INT
  rm -f "$errs"
  echo "up: stopped by Ctrl-C during terraform apply; it is not applied again" >&2
  return 130
}

cmd_up() {
  local name="${1:-}"; [[ -n "$name" ]] || usage; shift
  local ttl="3h" ami="AL2023_x86_64_STANDARD" type="m7i.xlarge" workers=1 version="1.36"
  local release="" karpenter=false
  # The Phase 2 cell (cell.sh); the defaults are the spikes' shape.
  local zones=2 system=1 system_type="t3.medium" hop=0 ebs=false ecr="" netpol=false
  local bank=false teardown=false
  local nitro=0 nitro_type="m7i.xlarge" nitro_pool="6G@0"
  # M4: EKS Auto Mode (--auto-mode). *_set: that flag was given.
  local auto=false workers_set=0 system_set=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      # The worker node group's AMI release; S5 starts one behind to upgrade.
      --release) release="$2"; shift 2 ;;
      # Spike S5: Karpenter's IAM in Terraform, and its chart once up.
      --karpenter) karpenter=true; shift ;;
      --ttl) ttl="$2"; shift 2 ;;
      --ami) ami="$2"; shift 2 ;;
      --type) type="$2"; shift 2 ;;
      --workers) workers="$2"; workers_set=1; shift 2 ;;
      --version) version="$2"; shift 2 ;;
      --zones) zones="$2"; shift 2 ;;
      --system) system="$2"; system_set=1; shift 2 ;;
      --system-type) system_type="$2"; shift 2 ;;
      --imds-hop-limit) hop="$2"; shift 2 ;;
      --ebs-csi) ebs=true; shift ;;
      --ecr) ecr="$2"; shift 2 ;;
      --network-policy) netpol=true; shift ;;
      --bank-drills) bank=true; shift ;;
      --teardown) teardown=true; shift ;;
      --nitro) nitro="$2"; shift 2 ;;
      --nitro-type) nitro_type="$2"; shift 2 ;;
      --nitro-pool) nitro_pool="$2"; shift 2 ;;
      --auto-mode) auto=true; shift ;;
      *) die "unknown flag $1" ;;
    esac
  done
  [[ "$name" =~ ^[a-z][a-z0-9-]{2,30}$ ]] || die "name must be 3-31 chars of a-z, 0-9 and -"
  [[ "$workers" =~ ^[0-9]+$ ]] || die "--workers wants a number"
  [[ "$nitro" =~ ^[0-9]+$ ]] || die "--nitro wants a number"
  if [[ "$auto" == true ]]; then
    # Refused here, before anything is read or made; the Terraform's own
    # precondition (main.tf) refuses the same at plan.
    local why=""
    [[ "$workers_set" == 0 || "$workers" == 0 ]] || why="$why --workers $workers"
    [[ "$system_set" == 0 ]] || why="$why --system"
    [[ "$karpenter" == false ]] || why="$why --karpenter"
    [[ "$nitro" == 0 ]] || why="$why --nitro $nitro"
    [[ "$ebs" == false ]] || why="$why --ebs-csi"
    [[ "$netpol" == false ]] || why="$why --network-policy"
    [[ "$bank" == false ]] || why="$why --bank-drills"
    [[ -z "$why" ]] || die "--auto-mode takes no$why: EKS Auto Mode runs every machine from the run's NodePool, with its own disks and network policy"
    # No node group: every machine is the run's NodePool's.
    workers=0
  fi
  region_only
  # Before anything is made: the API probe's tools and settings.
  local tool
  for tool in dig nc kubectl; do command -v "$tool" >/dev/null || die "up needs $tool (the cluster API probe)"; done
  check_api_settings
  [[ "$apply_retry_wait" =~ ^(0|[1-9][0-9]*)$ ]] || die "CLUSTER_APPLY_RETRY_WAIT=$apply_retry_wait: want whole seconds"
  # The account this run is made in, kept with its inputs: Terraform
  # refuses any other (allowed_account_ids), and down checks it first.
  local account; account="$(aws sts get-caller-identity --query Account --output text)"
  [[ "$account" =~ ^[0-9]{12}$ ]] || die "could not read this machine's AWS account"
  local ip; ip="$(curl -fsS --max-time 10 https://checkip.amazonaws.com | tr -d '[:space:]')"
  [[ "$ip" =~ ^[0-9.]+$ ]] || die "could not learn this machine's public address"
  local sd; sd="$(state_dir "$name")"
  mkdir -p "$sd"
  # The run's inputs are saved, so `down` destroys with the same values `up`
  # applied (the zone list, for one, depends on the worker type).
  local ttl_at; ttl_at="$(ttl_from_now "$ttl")"
  local teardown_at=""; [[ "$teardown" == true ]] && teardown_at="$ttl_at"
  jq -n --arg name "$name" --arg ttl "$ttl_at" --arg ami "$ami" \
    --arg type "$type" --argjson workers "$workers" --arg version "$version" --arg cidr "${ip}/32" \
    --arg release "$release" --argjson karpenter "$karpenter" \
    --argjson zones "$zones" --argjson system "$system" --arg system_type "$system_type" \
    --argjson hop "$hop" --argjson ebs "$ebs" --arg ecr "$ecr" --argjson netpol "$netpol" \
    --argjson bank "$bank" --arg teardown_at "$teardown_at" --arg account "$account" \
    --argjson nitro "$nitro" --arg nitro_type "$nitro_type" --arg nitro_pool "$nitro_pool" --argjson auto "$auto" \
    '{name: $name, ttl: $ttl, worker_ami_type: $ami, worker_instance_type: $type,
      aws_account: $account, region: "us-east-1",
      bank_drills: $bank, teardown_at: $teardown_at,
      worker_count: $workers, kubernetes_version: $version, api_allowed_cidrs: [$cidr],
      worker_release_version: $release, karpenter: $karpenter,
      zone_count: $zones, system_count: $system, system_instance_type: $system_type,
      worker_imds_hop_limit: $hop, ebs_csi: $ebs, network_policy: $netpol,
      nitro_count: $nitro, nitro_instance_type: $nitro_type, nitro_mempool: $nitro_pool, auto_mode: $auto,
      ecr_repos: ($ecr | split(",") | map(select(length > 0)))}' \
    > "$sd/run.tfvars.json"
  tf "$name" init -input=false -backend=false >/dev/null
  tf_apply "$name" -input=false -auto-approve -var-file="$sd/run.tfvars.json"
  local region; region="$(tf "$name" output -state="$sd/terraform.tfstate" -raw region)"
  aws eks update-kubeconfig --name "$name" --region "$region" --kubeconfig "$sd/kubeconfig" >/dev/null
  # Before the first kubectl or Helm call: every API address answers.
  wait_api_reachable "$name" "$sd" "$region"
  if [[ "$karpenter" == true ]]; then
    # Karpenter's chart is only on an OCI registry, which Helm reads from
    # 3.8 on (the first S5 run stopped here on 3.6). HELM picks the binary.
    local helm="${HELM:-helm}" hv
    hv="$("$helm" version --short 2>/dev/null | sed -E 's/^v([0-9]+)\.([0-9]+).*/\1 \2/')"
    read -r hmaj hmin <<<"${hv:-0 0}"
    (( hmaj > 3 || (hmaj == 3 && hmin >= 8) )) || die "Karpenter's chart needs Helm 3.8 or newer; $helm is ${hv:-missing} (set HELM=)"
    # The chart is fetched first, with no credentials and a time limit
    # (helm-fetch.sh), then installed from the file.
    helm_fetch "$helm" "$sd" "Karpenter's chart (oci://public.ecr.aws/karpenter/karpenter $KARPENTER_VERSION)" \
      oci://public.ecr.aws/karpenter/karpenter --version "$KARPENTER_VERSION" ||
      die "could not fetch Karpenter's chart; nothing was installed"
    # One replica: the chart's two want two machines, and the only machine
    # without the worker taint is the one system node.
    KUBECONFIG="$sd/kubeconfig" "$helm" upgrade --install karpenter "$sd/karpenter-$KARPENTER_VERSION.tgz" \
      --namespace kube-system \
      --set settings.clusterName="$name" --set replicas=1 --wait >/dev/null
    echo "up: Karpenter $KARPENTER_VERSION installed"
  fi
  date -u +%Y-%m-%dT%H:%M:%SZ > "$sd/started-at"
  echo "up: $name; kubeconfig $sd/kubeconfig"
}

# Same floor as m1/leak-check.sh and reap.sh: AWS CLI 2.34.35 first has
# --include-managed-resources. On an older or unreadable CLI the volume
# and network interface lists omit the flag so unmanaged cleanup still runs.
need_cli=2.34.35
cli_raw=""
cli_ok() {
  local v a b c x y z
  cli_raw="$(aws --version 2>&1 || true)"
  cli_raw="${cli_raw%%$'\n'*}"
  v="$(sed -n 's|^aws-cli/\([0-9][0-9]*\)\.\([0-9][0-9]*\)\.\([0-9][0-9]*\).*|\1 \2 \3|p' <<<"$cli_raw")"
  read -r a b c <<<"$v"
  IFS=. read -r x y z <<<"$need_cli"
  [[ -n "$v" ]] && (( a > x || (a == x && (b > y || (b == y && c >= z))) ))
}

# remove_leftovers deletes what the cluster's own add-ons made outside
# Terraform and can leave behind: network interfaces the VPC CNI made for a
# node ("aws-K8S-<instance>", tagged with the cluster's name), left
# "available" when the node is terminated, and EKS's own cluster security
# group, which EKS keeps while such an interface uses it. Either one holds
# its subnet or VPC, and destroy waits 20 minutes and fails (N1's teardown).
# On an Auto Mode cluster (--auto-mode) EKS makes those interfaces itself
# and tags them eks:eks-cluster-name instead.
remove_leftovers() {
  local name="$1" region="$2" id tag m="" item listed
  if cli_ok; then
    m=--include-managed-resources
  else
    echo "down: needs AWS CLI $need_cli or newer to list everything (this is: ${cli_raw:0:80}), so EKS Auto Mode's volumes and network interfaces may be hidden; everything else is cleaned up as usual" >&2
  fi
  for tag in cluster.k8s.amazonaws.com/name eks:eks-cluster-name; do
    # EC2 manages a managed interface, so it is reported, not deleted.
    # A failed list never stops down, but it is said.
    if listed="$(aws ec2 describe-network-interfaces ${m:+"$m"} --region "$region" \
        --filters "Name=tag:$tag,Values=$name" Name=status,Values=available \
        --query 'NetworkInterfaces[].{id: NetworkInterfaceId, managed: Operator.Managed}' --output json)"; then
      [[ -n "$listed" && "$listed" != None ]] || listed='[]'
      while read -r item; do
        [[ -n "$item" ]] || continue
        id="$(jq -r '.id? // empty' <<<"$item" 2>/dev/null || true)"
        [[ -n "$id" ]] || continue
        if [[ "$(jq -r '.managed // false' <<<"$item" 2>/dev/null || echo false)" == true ]]; then
          echo "down: keeping network interface $id: EC2 manages it, and it can hold the VPC until EC2 removes it"
          continue
        fi
        aws ec2 delete-network-interface --region "$region" --network-interface-id "$id" </dev/null &&
          echo "down: removed a network interface the cluster's network left behind ($tag): $id"
      done < <(jq -c '.[]?' <<<"$listed")
    else
      echo "down: listing leftover network interfaces ($tag) failed; going on" >&2
    fi
  done
  # The AWS Load Balancer Controller's security groups and target groups,
  # when its load balancer was deleted without it (the teardown Lambda,
  # reap.sh): a security group holds the VPC.
  for id in $(aws elbv2 describe-target-groups --region "$region" --query 'TargetGroups[].TargetGroupArn' --output text 2>/dev/null); do
    if [[ "$(aws elbv2 describe-tags --region "$region" --resource-arns "$id" \
        --query "TagDescriptions[0].Tags[?Key=='elbv2.k8s.aws/cluster'].Value | [0]" --output text 2>/dev/null)" == "$name" ]]; then
      aws elbv2 delete-target-group --region "$region" --target-group-arn "$id" 2>/dev/null &&
        echo "down: removed a target group the load balancer controller left: $id"
    fi
  done
  for id in $(aws ec2 describe-security-groups --region "$region" \
      --filters "Name=tag:elbv2.k8s.aws/cluster,Values=$name" --query 'SecurityGroups[].GroupId' --output text 2>/dev/null); do
    aws ec2 delete-security-group --region "$region" --group-id "$id" 2>/dev/null &&
      echo "down: removed a security group the load balancer controller left: $id"
  done
  # Volumes the CSI driver made for the run's claims (the gp3 class tags
  # them with the run's name and TTL), left unattached when the cluster
  # went first. This run's TTL too: an older run's of the same name are
  # reap.sh's to judge.
  local ttl; ttl="$(jq -r '.ttl // ""' "$(state_dir "$name")/run.tfvars.json" 2>/dev/null || true)"
  # A managed volume is tried too: EKS does not delete the volumes Auto Mode
  # made for claims, so a skipped one could bill for good. EC2 may refuse.
  # A failed list or delete never stops down, but it is said.
  if listed="$(aws ec2 describe-volumes ${m:+"$m"} --region "$region" --filters "Name=tag:aerol:run,Values=$name" "Name=tag:aerol:ttl,Values=$ttl" \
      Name=tag:aerol:purpose,Values=k8s-phase0 Name=status,Values=available --query 'Volumes[].VolumeId' --output text)"; then
    [[ "$listed" != None ]] || listed=""
    for id in $listed; do
      if aws ec2 delete-volume --region "$region" --volume-id "$id"; then
        echo "down: removed a volume the run's claims left: $id"
      else
        echo "down: could not remove volume $id, which the run's claims left; reap.sh tries again once its TTL has passed" >&2
      fi
    done
  else
    echo "down: listing leftover volumes failed; going on" >&2
  fi
  [[ "${3:-}" == with-cluster-sg ]] || return 0
  for id in $(aws ec2 describe-security-groups --region "$region" \
      --filters "Name=tag:aws:eks:cluster-name,Values=$name" --query 'SecurityGroups[].GroupId' --output text); do
    aws ec2 delete-security-group --region "$region" --group-id "$id" >/dev/null &&
      echo "down: removed EKS's cluster security group $id"
  done
  # An instance profile that Auto Mode or Karpenter made for a NodeClass,
  # left holding the run's node role because that NodeClass was not deleted
  # in time (cmd_down's kubectl calls are bounded): IAM refuses to delete a
  # role a profile still holds, so the destroy fails at the role. Terraform
  # makes no instance profile, so any profile holding this run's node role
  # is one of theirs. Only on the retry after a failed destroy, when the run
  # is ending anyway: a machine still using the profile loses its role.
  local role="$name-node" p
  for p in $(aws iam list-instance-profiles-for-role --role-name "$role" \
      --query 'InstanceProfiles[].InstanceProfileName' --output text 2>/dev/null); do
    aws iam remove-role-from-instance-profile --instance-profile-name "$p" --role-name "$role" &&
      aws iam delete-instance-profile --instance-profile-name "$p" &&
      echo "down: removed instance profile $p, which held the node role $role"
  done
  # The loop's last delete can fail. That must not end down (set -e) before
  # the destroy that follows.
  return 0
}

# The bank drills' audit buckets are emptied with lib/common.sh's
# empty_versioned_bucket (run.sh's, tested in safety/empty_bucket_test.go):
# every version and delete marker, with the governance bypass, a refusal
# reported instead of looped on, the rounds capped. The witness bucket is
# GOVERNANCE-locked for that: the node role cannot do this (it has no bypass
# right), the person tearing the run down can.
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"

cmd_down() {
  local name="${1:-}"; [[ -n "$name" ]] || usage
  local sd; sd="$(state_dir "$name")"
  [[ -f "$sd/terraform.tfstate" ]] || die "no state for $name in $sd"
  # Before anything is read or changed: the run's account and region.
  region_only
  same_account "$sd/run.tfvars.json"
  local state=(-input=false -auto-approve -state="$sd/terraform.tfstate" -var-file="$sd/run.tfvars.json")
  local region; region="$(tf "$name" output -state="$sd/terraform.tfstate" -raw region 2>/dev/null || echo "${AWS_REGION:-us-east-1}")"
  tf "$name" init -input=false -backend=false >/dev/null
  if jq -e '.karpenter == true' "$sd/run.tfvars.json" >/dev/null 2>&1; then
    # Karpenter's machines and instance profiles are not in Terraform's
    # state: have Karpenter remove them (deleting its NodePools ends their
    # machines; deleting the EC2NodeClasses ends the profiles, which would
    # otherwise keep the node role from being deleted), then end any machine
    # it left.
    KUBECONFIG="$sd/kubeconfig" kubectl delete nodepools.karpenter.sh --all --timeout=10m >/dev/null 2>&1 || true
    KUBECONFIG="$sd/kubeconfig" kubectl delete ec2nodeclasses.karpenter.k8s.aws --all --timeout=5m >/dev/null 2>&1 || true
    local left; left="$(aws ec2 describe-instances --region "$region" \
      --filters "Name=tag:kubernetes.io/cluster/$name,Values=owned" "Name=tag-key,Values=karpenter.sh/nodepool" \
        "Name=tag:aerol:ttl,Values=$(jq -r .ttl "$sd/run.tfvars.json")" \
        Name=instance-state-name,Values=pending,running,stopping,stopped \
      --query 'Reservations[].Instances[].InstanceId' --output text)" || {
      # One failed list must not end down (set -e) before the destroy: the
      # cluster would bill until someone ran it again.
      echo "down: listing the machines Karpenter left failed; going on, and reap.sh ends any by tag" >&2
      left=""
    }
    if [[ -n "$left" ]]; then
      echo "down: ending machines Karpenter left: $left"
      # shellcheck disable=SC2086
      aws ec2 terminate-instances --region "$region" --instance-ids $left >/dev/null || echo "down: ending them failed; reap.sh ends them by tag" >&2
      # shellcheck disable=SC2086
      aws ec2 wait instance-terminated --region "$region" --instance-ids $left || true
    fi
  fi
  if jq -e '.auto_mode == true' "$sd/run.tfvars.json" >/dev/null 2>&1; then
    # Auto Mode's machines and their instance profiles are EKS's, made for
    # the run's NodePools and NodeClasses (m4/nodes.yaml), and not in
    # Terraform's state. Deleting the NodePools ends the machines; deleting
    # the NodeClasses ends the instance profiles, which would otherwise keep
    # the node role from being deleted. EKS owns the machines, so any still
    # left end with the cluster itself (the destroy below). A machine whose
    # pods carry karpenter.sh/do-not-disrupt waits for them, up to the
    # NodePool's terminationGracePeriod (10m in m4/nodes.yaml); m4-eks.sh
    # down deletes those pods' namespaces first. A profile still holding the
    # node role when the destroy fails is removed on the retry
    # (remove_leftovers).
    KUBECONFIG="$sd/kubeconfig" kubectl delete nodepools.karpenter.sh --all --timeout=10m >/dev/null 2>&1 || true
    KUBECONFIG="$sd/kubeconfig" kubectl delete nodeclasses.eks.amazonaws.com --all --timeout=5m >/dev/null 2>&1 || true
  fi
  # Machines first, then what they left, then the rest. Nothing here may
  # stop the destroy: a step that fails is reported, and what it leaves is
  # tagged for reap.sh.
  tf "$name" destroy "${state[@]}" -target=aws_eks_node_group.worker -target=aws_eks_node_group.system ||
    echo "down: destroying the node groups failed; going on" >&2
  # The audit buckets, after the nodes (nothing writes to them any more).
  # One that cannot be emptied does not block the destroy: Terraform removes
  # everything else and leaves that bucket, which reap.sh empties and deletes
  # once the run's TTL has passed (its lifecycle rule expires what is left).
  local kept=""
  if jq -e '.bank_drills == true' "$sd/run.tfvars.json" >/dev/null 2>&1; then
    local b
    for b in witness_bucket export_bucket; do
      b="$(tf "$name" output -state="$sd/terraform.tfstate" -raw "$b" 2>/dev/null || true)"
      [[ -n "$b" ]] || continue
      empty_versioned_bucket "$b" aws --region "$region" || kept="$kept s3://$b"
    done
  fi
  remove_leftovers "$name" "$region"
  if ! tf "$name" destroy "${state[@]}"; then
    echo "down: destroy failed; removing leftovers and trying once more" >&2
    remove_leftovers "$name" "$region" with-cluster-sg
    if ! tf "$name" destroy "${state[@]}"; then
      die "destroy failed again${kept:+ (not emptied:$kept)}; run cluster.sh down $name again, or reap.sh once its TTL has passed"
    fi
  fi
  if [[ -f "$sd/started-at" ]]; then
    echo "down: $name; ran from $(cat "$sd/started-at") to $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  fi
}

cmd_kubeconfig() {
  local name="${1:-}"; [[ -n "$name" ]] || usage
  local f; f="$(state_dir "$name")/kubeconfig"
  [[ -f "$f" ]] || die "no kubeconfig for $name"
  echo "$f"
}

# cmd_allow_ip adds this machine's current public address to the cluster
# API's allow list. `up` allows only the address it ran from, and a home
# connection's address can change mid-run (it did during S3's sixth run, and
# every kubectl call then timed out). The saved inputs get it too, so `down`
# does not try to take it away.
cmd_allow_ip() {
  local name="${1:-}"; [[ -n "$name" ]] || usage
  local sd; sd="$(state_dir "$name")"
  [[ -f "$sd/run.tfvars.json" ]] || die "no saved inputs for $name"
  # A write to the cluster: the run's account and region first.
  region_only
  same_account "$sd/run.tfvars.json"
  local ip; ip="$(curl -fsS --max-time 10 https://checkip.amazonaws.com | tr -d '[:space:]')"
  [[ "$ip" =~ ^[0-9.]+$ ]] || die "could not learn this machine's public address"
  if jq -e --arg c "${ip}/32" '.api_allowed_cidrs | index($c)' "$sd/run.tfvars.json" >/dev/null; then
    echo "allow-ip: ${ip}/32 is already allowed"; return 0
  fi
  local cidrs; cidrs="$(jq -r --arg c "${ip}/32" '(.api_allowed_cidrs + [$c]) | join(",")' "$sd/run.tfvars.json")"
  local region; region="$(tf "$name" output -state="$sd/terraform.tfstate" -raw region 2>/dev/null || echo "${AWS_REGION:-us-east-1}")"
  local id; id="$(aws eks update-cluster-config --region "$region" --name "$name" \
    --resources-vpc-config "publicAccessCidrs=$cidrs" --query update.id --output text)"
  while [[ "$(aws eks describe-update --region "$region" --name "$name" --update-id "$id" --query update.status --output text)" == InProgress ]]; do
    sleep 15
  done
  jq --arg c "${ip}/32" '.api_allowed_cidrs += [$c]' "$sd/run.tfvars.json" > "$sd/run.tfvars.json.new"
  mv "$sd/run.tfvars.json.new" "$sd/run.tfvars.json"
  echo "allow-ip: $name now allows $cidrs"
}

case "${1:-}" in
  up) shift; cmd_up "$@" ;;
  allow-ip) shift; cmd_allow_ip "$@" ;;
  down) shift; cmd_down "$@" ;;
  kubeconfig) shift; cmd_kubeconfig "$@" ;;
  *) usage ;;
esac
