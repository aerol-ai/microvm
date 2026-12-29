#!/usr/bin/env bash
# common.sh — readiness helpers shared by run.sh. Sourced, not executed.
#
# All waits are bounded with backoff so slow DNS/TLS propagation produces a
# clear timeout, never a hang and never a false "ready".

# SSH_OPTS — shared non-interactive options for every harness SSH call. No host
# key prompts (throwaway boxes) and a short connect timeout so a not-yet-booted
# instance fails fast into the retry loop instead of hanging ~2 minutes on the
# kernel TCP timeout.
# LogLevel=ERROR: with UserKnownHostsFile=/dev/null every connection emits
# "Warning: Permanently added ... to the list of known hosts." on stderr, and
# callers that capture 2>&1 then parse that line as the command's output.
SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o ConnectTimeout=10 -o BatchMode=yes -o LogLevel=ERROR)

# AEROL_TEST_IMAGE is the image the live runs make their plain sandboxes
# from, and the one run.sh pins the warm pools to (a create from any other
# name misses them). It is the ECR Public copy of Docker's official
# alpine:3.20, with the same digest: Docker Hub limits anonymous pulls per
# IP, and a paid live run failed half way on toomanyrequests (#1793). It
# must equal the Go suite's harness.DefaultImage; safety/test_images_test.go
# checks that.
AEROL_TEST_IMAGE=public.ecr.aws/docker/library/alpine:3.20

# tf_init_failover runs `terraform <args>` (an init) so that a provider
# download failing does not stop the run. Some providers are served from
# GitHub release assets (cloudflare), and on 2026-11-09 those answered 504
# from this laptop for hours: every run died at init with "Failed to install
# provider". So:
#   1. every init shares one plugin cache (AEROL_TF_PLUGIN_CACHE, default
#      ~/.terraform.d/plugin-cache), so a provider any run in any worktree
#      downloaded once is reused instead of downloaded again;
#   2. if init still fails, it is retried once with -plugin-dir pointed at
#      that cache, which installs providers with no network at all;
#   3. a new machine has nothing in that cache, so if that fails too, init
#      is retried with the download mirror's copy of the providers
#      (<mirror>/tf-providers/, a Terraform network mirror on S3 that
#      scripts/mirror-sync.sh --tf-providers fills on every release) as the
#      only provider source. AEROL_DOWNLOAD_MIRROR=off skips it.
# Usage: TF_DATA_DIR=... tf_init_failover -chdir=<dir> init <init flags...>
tf_init_failover() {
  local cache="${AEROL_TF_PLUGIN_CACHE:-$HOME/.terraform.d/plugin-cache}"
  local mirror="${AEROL_DOWNLOAD_MIRROR-https://aerolvm-downloads.s3.us-east-1.amazonaws.com}"
  mkdir -p "$cache"
  # The repo's lock file is not committed, so without this Terraform >= 1.4
  # would skip the cache for every provider it has no recorded checksum for.
  export TF_PLUGIN_CACHE_DIR="$cache" TF_PLUGIN_CACHE_MAY_BREAK_DEPENDENCY_LOCK_FILE=true
  if terraform "$@"; then
    return 0
  fi
  echo "terraform init failed; retrying with the providers already in ${cache} (no download)" >&2
  if terraform "$@" -plugin-dir="$cache"; then
    return 0
  fi
  [[ -n "$mirror" && "$mirror" != "off" ]] || return 1
  echo "terraform init failed again; retrying with the providers on ${mirror%/}/tf-providers/" >&2
  # The plugin cache still applies, so what this downloads is reused next time.
  local rc=0 tfrc
  tfrc="$(mktemp)"
  printf 'provider_installation {\n  network_mirror {\n    url = "%s/tf-providers/"\n  }\n}\n' "${mirror%/}" >"$tfrc"
  TF_CLI_CONFIG_FILE="$tfrc" terraform "$@" || rc=$?
  rm -f "$tfrc"
  return "$rc"
}

# download_mirror_tfvar_args prints the Terraform flag that turns on the node
# bootstrap's download mirror fallback (Terraform variable download_mirror),
# from DOWNLOAD_MIRROR/AEROL_DOWNLOAD_MIRROR: nothing when it is empty or
# "off", so the bootstrap then renders exactly as before.
download_mirror_tfvar_args() {
  local mirror="${AEROL_DOWNLOAD_MIRROR-https://aerolvm-downloads.s3.us-east-1.amazonaws.com}"
  [[ -n "$mirror" && "$mirror" != "off" ]] || return 0
  printf -- '-var=download_mirror=%s\n' "${mirror%/}"
}

# stage_to_node: every file this machine hands a node goes through S3, never
# scp (lib/stage.sh says why). Sourced here so every harness script has it.
# shellcheck source=stage.sh
source "$(dirname "${BASH_SOURCE[0]}")/stage.sh"

# resolve_ssh_identity picks the private key the deployment's nodes actually
# trust and wires it into SSH_OPTS, so every harness SSH call gets it — not
# just the test suite.
#
# This has to happen BEFORE provisioning, because wait_for_cloud_init is an
# SSH call. Without an identity it fails for the whole timeout, the harness
# cannot tell that user-data is still running, and the daemon then gets only
# the health budget to finish booting — which looks like "infra not ready"
# and is reported as inconclusive. The failure-log collection is SSH too, so
# the one artifact that would explain it is empty as well.
#
# Two provisioning shapes, and the order matters. When ssh_key_name names an
# EXISTING EC2 key pair, Terraform ignores ssh_public_key_path entirely, so
# deriving from the latter picks a key the nodes have never heard of. Only
# when no key pair is named does Terraform upload ssh_public_key_path,
# making its private half the right one.
#
# Args: <scenario-tfvars-path> <prod-tfvars-path>
resolve_ssh_identity() {
  local scenario_tfvars="$1" prod_tfvars="$2"
  if [[ -n "${AEROL_SSH_IDENTITY_FILE:-}" ]]; then
    SSH_OPTS+=(-i "${AEROL_SSH_IDENTITY_FILE}")
    echo "ssh identity: ${AEROL_SSH_IDENTITY_FILE} (from AEROL_SSH_IDENTITY_FILE)" >&2
    return 0
  fi

  local key_name pub priv candidate
  priv=""
  key_name="$(tfvar_from_files ssh_key_name "$prod_tfvars" "$scenario_tfvars")"
  if [[ -n "$key_name" ]]; then
    for candidate in "$HOME/.ssh/${key_name}.pem" "$HOME/.ssh/${key_name}"; do
      [[ -f "$candidate" ]] && { priv="$candidate"; break; }
    done
    if [[ -z "$priv" ]]; then
      echo "ssh identity: the deployment uses EC2 key pair '${key_name}' and its private key is not at ~/.ssh/${key_name}.pem — cloud-init waits, failure diagnostics and node-inspecting use cases will all fail or skip. Put it there or set AEROL_SSH_IDENTITY_FILE." >&2
      return 0
    fi
  else
    pub="$(tfvar_from_files ssh_public_key_path "$prod_tfvars" "$scenario_tfvars")"
    pub="${pub:-$HOME/.ssh/id_rsa.pub}"
    pub="${pub/#\~/$HOME}"
    if [[ -f "${pub%.pub}" ]]; then
      priv="${pub%.pub}"
    else
      echo "ssh identity: none at ${pub%.pub} — cloud-init waits, failure diagnostics and node-inspecting use cases will all fail or skip. Set AEROL_SSH_IDENTITY_FILE to override." >&2
      return 0
    fi
  fi

  export AEROL_SSH_IDENTITY_FILE="$priv"
  SSH_OPTS+=(-i "$priv")
  echo "ssh identity: ${priv}" >&2
}

# tfvar_from_files prints one scalar variable, taking the LAST definition
# across the files given — the same precedence Terraform applies to chained
# -var-file flags, so what this reads is what the apply used. Deliberately
# forgiving: a missing file or key means "use the default", never an error.
tfvar_from_files() {
  local key="$1"; shift
  local file value found=""
  for file in "$@"; do
    [[ -f "$file" ]] || continue
    value="$(sed -n "s/^[[:space:]]*${key}[[:space:]]*=[[:space:]]*\"\{0,1\}\([^\"]*\)\"\{0,1\}[[:space:]]*\$/\1/p" "$file" | tail -1)"
    [[ -n "$value" ]] && found="$value"
  done
  printf '%s' "$found"
}

# kill_matching <ERE>: TERM to every process whose command line matches
# <ERE>, as pkill -f does, but read from ps, which macOS and Linux both
# have. pkill is not on every Linux host, and without it nothing was
# stopped, with no word said. Like pkill on macOS, it spares its own shell
# and every process above it: the shell that started the run can hold the
# pattern too (zsh -c '… port-forward svc/aerolvm-gateway 21212 …;
# ./k8s/cell.sh drills'), and a TERM to it would end the run. $BASHPID is
# its own shell when it runs in a subshell, a pipe or with &; $$ is the
# script. bash 3.2 (macOS's /bin/bash) has no $BASHPID: there a sh run
# with exec from $( ) gives its parent, which is that same shell. When ps
# fails, it says so on stderr and returns 1. k8s/lib.sh has the same
# function (a guard test keeps them the same).
kill_matching() {
  local all pid ppid cmd p up spare=" "
  if ! all="$(ps -A -ww -o pid=,ppid=,command= 2>/dev/null)"; then
    echo "${0##*/}: cannot list processes (ps failed), so nothing matching '$1' is stopped" >&2
    return 1
  fi
  for p in "${BASHPID:-$(exec sh -c 'echo "$PPID"')}" "$$"; do
    while [[ "$p" =~ ^[1-9][0-9]*$ && "$spare" != *" $p "* ]]; do
      spare+="$p "
      up=""
      while read -r pid ppid cmd; do
        if [[ "$pid" == "$p" ]]; then up="$ppid"; break; fi
      done <<<"$all"
      p="$up"
    done
  done
  while read -r pid ppid cmd; do
    if [[ "$spare" != *" $pid "* && "$cmd" =~ $1 ]]; then kill -TERM "$pid" 2>/dev/null || true; fi
  done <<<"$all"
}

# wait_for_cloud_init <ssh_target> [timeout_s]
# Blocks until the instance's user-data (cloud-init) has finished. Domain
# scenarios get this slack for free from the DNS+TLS waits that run before the
# health probe; local-mode has neither, so without this the single health
# budget starts the moment `terraform apply` returns — which is when the
# instance reaches "running", well before apt/sandboxd-download/docker/daemon
# start finish. `cloud-init status --wait` is the canonical "box is ready"
# signal: it blocks server-side until user-data completes, then exits non-zero
# iff user-data errored (which we surface rather than racing the daemon).
wait_for_cloud_init() {
  local target="$1" timeout="${2:-600}"
  local deadline=$(( $(date +%s) + timeout ))
  # Outer loop: tolerate the window where sshd itself isn't up yet. Each
  # attempt blocks in `--wait`, so a single success ends it.
  while (( $(date +%s) < deadline )); do
    local out rc
    out=$(ssh "${SSH_OPTS[@]}" "$target" 'sudo cloud-init status --wait' 2>&1)
    rc=$?
    if (( rc == 0 )); then
      echo "cloud-init: ${target} done"
      return 0
    fi
    # rc 2 == cloud-init finished with a recoverable warning ("degraded done");
    # the daemon may still be fine, so treat it as ready but note it.
    if grep -q 'status: done' <<<"$out"; then
      echo "cloud-init: ${target} done (with warnings)"
      return 0
    fi
    # Finished, but a user-data step failed: waiting longer won't change
    # it. Return 2 so a caller can tell this from a timeout.
    if grep -q 'status: error' <<<"$out"; then
      echo "cloud-init: ${target} finished with an error" >&2
      return 2
    fi
    sleep 10
  done
  echo "cloud-init: ${target} did not finish after ${timeout}s" >&2
  return 1
}

# dump_service_logs <ssh_target> <service> [lines]
# Best-effort dump of a systemd unit's STATE + journal from a remote node. The
# journal alone doesn't answer "is the app actually running?" — a unit can be
# crash-looping (active=activating, restart-counting), dead after exhausting its
# restart budget, or never installed. So we lead with is-active / is-enabled and
# the `systemctl status` header (load/active/sub state, main PID, last exit
# code, NRestarts) before the log tail, then probe whether anything is listening
# on the API port. Never fails the caller — this runs on the already-broken
# inconclusive path, so a node we can't SSH into (spot reclaim) must not mask the
# original problem.
dump_service_logs() {
  local target="$1" svc="$2" lines="${3:-200}"
  echo "===== ${svc} @ ${target} ====="
  if ! ssh -n "${SSH_OPTS[@]}" "$target" "
      echo '--- is-active / is-enabled ---'
      systemctl is-active ${svc}; systemctl is-enabled ${svc} 2>/dev/null || true
      echo '--- systemctl status (state, main PID, last exit, restarts) ---'
      sudo systemctl status ${svc} --no-pager -n 0 || true
      echo '--- listeners on :21212 (is the API actually bound?) ---'
      sudo ss -ltnp 2>/dev/null | grep -E ':21212\b' || echo '(nothing listening on 21212)'
      if [[ '${svc}' == sandboxd ]]; then
        echo '--- cluster/gossip/raft events (FULL boot journal, grepped) ---'
        # The steady-state tail below loses the boot-time gossip/raft/memberlist
        # handshake — exactly the lines that explain a stuck join. Pull them from
        # the whole current-boot journal (-b) so they survive regardless of age.
        sudo journalctl -u ${svc} -b --no-pager 2>/dev/null \
          | grep -iE 'cluster|gossip|memberlist|serf|raft|swim|join|leav|voter|leader|peer|bootstrap|secret|encrypt|decrypt|mtls|handshake|advertise|bind' \
          | grep -ivE 'request complete|drain-state lookup|placements lookup' \
          || echo '(no cluster/gossip/raft lines in boot journal)'
        echo '--- mount sweep / orphan reaping (FULL boot journal, grepped) ---'
        # The reconcile sweep runs every 5 minutes, so the line that explains a
        # killed mount (UC-84) is usually long gone from the tail below.
        sudo journalctl -u ${svc} -b --no-pager 2>/dev/null \
          | grep -iE 'mounts sweep|orphan|mount process exited|mount external storage' \
          || echo '(no mount sweep / orphan lines in boot journal)'
      fi
      if [[ '${svc}' == caddy ]]; then
        echo '--- certificate events (FULL boot journal, grepped, first 300) ---'
        # The tail below loses Caddy's first seconds: whether a stored
        # certificate loaded, a renewal started, and a reload cancelled it.
        # On #2488's run they were gone, and the failure looked like a hang.
        sudo journalctl -u ${svc} -b --no-pager 2>/dev/null \
          | grep -iE 'certificate|renew|obtain|acme|maintenance|context canceled' \
          | awk 'NR <= 300 { print } END { if (NR == 0) print \"(no certificate lines in boot journal)\" }'
      fi
      echo '--- journal (last ${lines} lines) ---'
      sudo journalctl -u ${svc} --no-pager -n ${lines}
    " 2>&1; then
    echo "(could not reach ${target} or unit ${svc} absent)"
  fi
  echo "===== end ${svc} @ ${target} ====="
}

# dump_cluster_membership <ssh_target> <pat> [label]
# Snapshot what ONE node believes the cluster looks like, hit on its own
# loopback API (127.0.0.1:21212) so the answer is that node's local view rather
# than whatever the ingress/LB happens to route to. Prints the member list and
# the current Raft leader. The whole point on a failed bring-up is to see a
# split: if every node reports members=1 and no leader, gossip never converged
# and the control-plane tier is unreachable (firewall, key mismatch, or the
# seed/server nodes never came up). Never fails the caller — best-effort, runs
# on the already-broken path next to dump_service_logs.
dump_cluster_membership() {
  local target="$1" pat="$2" label="${3:-}"
  echo "===== cluster view @ ${target} ${label:+(${label})} ====="
  if ! ssh -n "${SSH_OPTS[@]}" "$target" "
      auth=''
      [[ -n '${pat}' ]] && auth='-H \"Authorization: Bearer ${pat}\"'
      echo '--- /v1/cluster/members (this node'\''s local view) ---'
      eval curl -s --max-time 5 \$auth http://127.0.0.1:21212/v1/cluster/members | jq . 2>/dev/null \
        || echo '(members query failed — API down or not in cluster mode)'
      echo '--- /v1/cluster/leader ---'
      eval curl -s --max-time 5 \$auth http://127.0.0.1:21212/v1/cluster/leader | jq . 2>/dev/null \
        || echo '(leader query failed)'
    " 2>&1; then
    echo "(could not reach ${target})"
  fi
  echo "===== end cluster view @ ${target} ====="
}

# dump_node_diagnostics <ssh_target> [seed_private_ip] [label]
# Deep per-node forensics for a cluster that won't form. The journal alone never
# explains a failed JOIN, because the join happens in user-data long before
# sandboxd's own logs: the bootstrap template runs cluster-init.sh (seed) or
# polls S3 for the seed's gossip key + TLS bundle and runs cluster-join.sh
# (joiner), all teed to /var/log/aerolvm-bootstrap.log. This grabs that file
# plus the rendered cluster.env (peers / role / bind+advertise addrs — secrets
# redacted), the actual listening sockets on the raft/gossip/API ports, and a
# live TCP reachability probe from this node to the seed's raft (7000) and
# gossip-tcp (7001) ports. Together those answer the three real questions:
# did the join script run and succeed? is the daemon bound on the cluster
# ports? and can this node even reach the seed across the security group?
# Best-effort: never fails the caller (runs on the already-broken path).
dump_node_diagnostics() {
  local target="$1" seed_private_ip="${2:-}" label="${3:-}"
  echo "===== node diagnostics @ ${target} ${label:+(${label})} ====="
  if ! ssh -n "${SSH_OPTS[@]}" "$target" "
      echo '--- identity (hostname / role tag / ip / routes) ---'
      hostname; echo
      ip -4 -o addr show scope global 2>/dev/null || true
      echo
      echo '--- bootstrap + cluster-init/join log (/var/log/aerolvm-bootstrap.log) ---'
      sudo cat /var/log/aerolvm-bootstrap.log 2>/dev/null || echo '(no bootstrap log — user-data may not have run)'
      echo
      echo '--- cloud-init tail (/var/log/cloud-init-output.log, last 120) ---'
      sudo tail -n 120 /var/log/cloud-init-output.log 2>/dev/null || echo '(no cloud-init-output.log)'
      echo
      echo '--- cloud-init status ---'
      sudo cloud-init status --long 2>/dev/null || true
      echo
      echo '--- rendered cluster config (/etc/sandboxd/cluster.env, secrets redacted) ---'
      if sudo test -f /etc/sandboxd/cluster.env; then
        sudo sed -E 's/^(SB_GOSSIP_SECRET_KEY|SB_CREDENTIAL_ENCRYPTION_KEY)=.*/\1=<redacted>/' /etc/sandboxd/cluster.env
      else
        echo '(no cluster.env — this node never ran cluster-init/join; it is NOT in cluster mode)'
      fi
      echo
      echo '--- listeners on cluster ports (7000 raft / 7001 gossip / 7002 mTLS / 21212 api) ---'
      sudo ss -ltnup 2>/dev/null | grep -E ':(7000|7001|7002|21212)\b' || echo '(nothing listening on cluster ports)'
      echo
      echo '--- reachability probe to seed (${seed_private_ip}) ---'
      if [[ -n '${seed_private_ip}' ]]; then
        for port in 7000 7001; do
          if timeout 3 bash -c \"echo > /dev/tcp/${seed_private_ip}/\$port\" 2>/dev/null; then
            echo \"  seed ${seed_private_ip}:\$port  OPEN\"
          else
            echo \"  seed ${seed_private_ip}:\$port  UNREACHABLE (security group / seed down / not bound)\"
          fi
        done
      else
        echo '  (seed private IP unknown — skipping probe)'
      fi
    " 2>&1; then
    echo "(could not reach ${target})"
  fi
  echo "===== end node diagnostics @ ${target} ====="
}

# stage_wasm_modules <fixtures_dir> <config_cluster_yml> <caps_domain> <targets_json>
# Copies the curated standard .wasm modules onto every node's modules_dir under
# their reserved alias filename, then restarts sandboxd. Returns non-zero on any
# failure so the caller can mark the scenario inconclusive.
#
# WHY this exists: the harness provisions with Terraform ONLY (never Ansible).
# Terraform flattens wasm.standard_modules to the "alias=alias.wasm" contract
# (SB_WASM_STANDARD_MODULES) but does NOT stage the bytes — that is Ansible's
# playbooks/stage-wasm-modules.yml. sandboxd's seedStandardModules resolves each
# alias to a PRE-STAGED local file and does not fetch URL-sourced modules at
# boot. So without this step modules_dir is empty, the node advertises no wasm
# inventory, and cluster placement (every scenario runs cluster-init, so even
# single-node is a 1-member real cluster) rejects each wasm create with
# ErrNoPlacementTarget. This mirrors what stage-wasm-modules.yml does: each node
# downloads the modules itself and checks the digest pinned in modules.yml.
# Pushing them from the operator's machine instead (about 65 MB per worker node)
# took hours on a slow uplink: 2026-10-09, cluster-hetero-lite sat 26 min on one
# 26 MB scp at 24 KB/s, with three more nodes to go. The verified local fixtures
# are the fallback, for a node that cannot reach the module URL.
stage_wasm_modules() {
  local fxdir="$1" config_cluster="$2" caps_domain="$3" targets="$4"
  local modules_dir
  modules_dir=$(yq -r '.wasm.modules_dir // "/var/lib/sandboxd/wasm/modules"' "$config_cluster")

  # Ensure the (gitignored) fixture bytes exist + match their pinned sha256.
  if ! bash "${fxdir}/fetch.sh"; then
    echo "stage_wasm: fetching fixture modules failed" >&2
    return 1
  fi

  # Resolve the per-node IP set. Domain scenarios only stage worker-capable
  # nodes: pure ingress/server roles do not own sandboxes, and restarting them
  # for module staging can destabilize health/gossip during bootstrap.
  local ips=()
  if [[ "$caps_domain" == "true" ]]; then
    while IFS= read -r ip; do [[ -n "$ip" ]] && ips+=("$ip"); done \
      < <(echo "$targets" | jq -r '
        .nodes[]
        | select(
            ((.role // "mixed") | ascii_downcase | split(",") | map(gsub("^\\s+|\\s+$"; ""))) as $roles
            | ($roles | any(. == "worker" or . == "mixed"))
          )
        | .public_ip
      ')
  else
    ips+=("$(echo "$targets" | jq -r '.seed_ip')")
  fi
  [[ "${#ips[@]}" -gt 0 ]] || { echo "stage_wasm: no worker-capable node IPs in targets" >&2; return 1; }

  local n
  n=$(yq -r '.standard_modules | length' "${fxdir}/modules.yml")
  [[ "$n" =~ ^[0-9]+$ && "$n" -gt 0 ]] || { echo "stage_wasm: no modules in ${fxdir}/modules.yml" >&2; return 1; }

  local ip tgt i alias ref digest file
  for ip in "${ips[@]}"; do
    tgt="ubuntu@${ip}"
    # Block until THIS node's user-data finished before touching its sandboxd.
    # The domain branch only waits on DNS/TLS/health, which proves the SEED
    # answers (Caddy fronts the API) — a joiner can still be mid-bootstrap here.
    # install.sh writes+enables the sandboxd unit late, so a restart that races
    # it fails "Unit sandboxd.service not found" and aborts the whole scenario
    # as inconclusive. cloud-init status --wait is idempotent and returns at
    # once on an already-finished box, so this only costs time on the real race.
    if ! wait_for_cloud_init "$tgt"; then
      echo "stage_wasm: ${tgt} cloud-init did not finish" >&2
      return 1
    fi
    if ! ssh "${SSH_OPTS[@]}" "$tgt" "sudo mkdir -p '${modules_dir}'"; then
      echo "stage_wasm: mkdir ${modules_dir} on ${tgt} failed" >&2
      return 1
    fi
    for i in $(seq 0 $((n - 1))); do
      alias=$(yq -r ".standard_modules[$i].alias" "${fxdir}/modules.yml")
      ref=$(yq -r ".standard_modules[$i].ref" "${fxdir}/modules.yml")
      digest=$(yq -r ".standard_modules[$i].digest" "${fxdir}/modules.yml")
      # fetch.sh names each local file after the URL basename (sans query).
      file="${fxdir}/$(basename "${ref%\?*}")"
      # ubuntu can't write modules_dir directly; land in /tmp then sudo-install
      # under the reserved alias filename SB_WASM_STANDARD_MODULES expects.
      if ! ssh "${SSH_OPTS[@]}" "$tgt" \
             "curl -fsSL --retry 3 --max-time 300 -o '/tmp/${alias}.wasm' '${ref}' \
              && echo '${digest#sha256:}  /tmp/${alias}.wasm' | sha256sum -c --quiet -"; then
        echo "stage_wasm: ${tgt} could not download ${alias}; staging the local fixture through S3" >&2
        if ! stage_to_node "$tgt" /tmp/aerol-wasm-stage "$file" ||
           ! ssh "${SSH_OPTS[@]}" "$tgt" "mv -f '/tmp/aerol-wasm-stage/$(basename "$file")' '/tmp/${alias}.wasm'"; then
          echo "stage_wasm: staging ${alias} on ${tgt} failed" >&2
          return 1
        fi
      fi
      if ! ssh "${SSH_OPTS[@]}" "$tgt" \
             "sudo install -m 0644 '/tmp/${alias}.wasm' '${modules_dir}/${alias}.wasm' && rm -f '/tmp/${alias}.wasm'"; then
        echo "stage_wasm: staging ${alias} on ${tgt} failed" >&2
        return 1
      fi
    done
    # sandboxd seeds standard modules only at boot, so restart to pick up the
    # now-staged files and re-advertise the node's wasm inventory to placement.
    if ! ssh "${SSH_OPTS[@]}" "$tgt" "sudo systemctl restart sandboxd"; then
      echo "stage_wasm: restarting sandboxd on ${tgt} failed" >&2
      return 1
    fi
    echo "stage_wasm: ${tgt} staged ${n} modules + restarted sandboxd"
  done
}

# direct_resolve_args <url>
# Prints `--resolve host:443:ip` for curl, with ip from a direct DNS query.
# The leased hostname is queried before its record exists, and macOS's
# system resolver then serves the cached NXDOMAIN for the zone's negative TTL
# (1800s on our Cloudflare zones). `host`/`dig` bypass that cache, so
# wait_for_dns passed while curl/openssl/Go still failed to resolve, and three
# healthy clusters were marked inconclusive (2026-09-28). Prints nothing for
# IP literals, localhost, or when dig has no answer.
direct_resolve_args() {
  local url="$1" host ip
  host=$(printf '%s' "$url" | sed -E 's#^[a-zA-Z]+://([^/:]+).*#\1#')
  [[ -z "$host" || "$host" == "$url" || "$host" == localhost || "$host" =~ ^[0-9.]+$ ]] && return 0
  ip=$(direct_resolve_ip "$host")
  [[ -n "$ip" ]] && printf -- '--resolve %s:443:%s' "$host" "$ip"
  return 0
}

# direct_resolve_ip <host> — the last A record, asked of the zone's own
# nameservers first. A recursive resolver (the laptop's, often 8.8.8.8)
# caches a miss for the zone's SOA minimum (1800 s on the test zones): one
# lookup made while the record did not exist yet, by a person or an earlier
# run, then breaks every curl for half an hour (2026-11-08, adopt gate step 2).
# The zone is the host's last two labels, which holds for every test domain.
direct_resolve_ip() {
  local host="$1" zone ns ip
  zone=$(printf '%s' "$host" | awk -F. 'NF>=2 {print $(NF-1)"."$NF}')
  for ns in $(dig +short NS "$zone" 2>/dev/null); do
    ip=$(dig +short A "$host" "@${ns%.}" 2>/dev/null | grep -E '^[0-9]+(\.[0-9]+){3}$' | tail -1)
    if [[ -n "$ip" ]]; then printf '%s\n' "$ip"; return 0; fi
  done
  dig +short A "$host" 2>/dev/null | grep -E '^[0-9]+(\.[0-9]+){3}$' | tail -1
}

# mint_suite_token <ssh_target> <pat> <scenario> [timeout_s]
# Under SB_PAT_SCOPE=host (capability pat-scope-host; identity-and-access
# T10) the PAT works only from a loopback peer and from mTLS cluster peers,
# so the health probes, the member wait and the whole suite need a named
# credential. This mints an admin avm_ token on the seed's loopback with the
# PAT and prints it. An admin is bound to every team and holds fleet.admin,
# so it passes every gate the PAT passed. The PAT goes to curl on stdin
# (-H @-), never into an argv a remote `ps` or the sudo log would show.
# Retries while the daemon is still coming up.
mint_suite_token() {
  local target="$1" pat="$2" scenario="$3" timeout="${4:-${AEROL_HEALTH_TIMEOUT:-600}}"
  local deadline=$(( $(date +%s) + timeout ))
  local body out="" token=""
  body=$(printf '{"name":"itest-harness-%s-%s","role":"admin","team":"*","expires_in":"24h"}' "$scenario" "$(date +%s)")
  while (( $(date +%s) < deadline )); do
    out=$(printf 'Authorization: Bearer %s\n' "$pat" | ssh "${SSH_OPTS[@]}" "$target" \
      "curl -sS -m 20 -X POST -H @- -H 'Content-Type: application/json' --data '${body}' http://127.0.0.1:21212/v1/tokens" 2>/dev/null) || out=""
    token=$(printf '%s' "$out" | jq -r '.token // empty' 2>/dev/null || true)
    if [[ "$token" == avm_* ]]; then
      echo "mint_suite_token: admin token minted on ${target}" >&2
      printf '%s\n' "$token"
      return 0
    fi
    sleep 5
  done
  echo "mint_suite_token: no admin token from ${target} within ${timeout}s (last answer: ${out:0:200})" >&2
  return 1
}

# wait_for_health <base_url> <pat> [timeout_s]
# Polls /v1/capacity (authenticated) until HTTP 200 or timeout.
# Default 600s, override with AEROL_HEALTH_TIMEOUT. 300s was too tight on a
# fresh ingress: first-boot HTTPS came up after the window twice
# (T19 S6 ~5 min late; a hetero-lite validation run was marked inconclusive
# and nearly torn down while the cluster was healthy). See TODOS "First boot
# Caddy config lacks S3 certificate storage".
wait_for_health() {
  local base="$1" pat="$2" timeout="${3:-${AEROL_HEALTH_TIMEOUT:-600}}"
  local deadline=$(( $(date +%s) + timeout ))
  while (( $(date +%s) < deadline )); do
    local code
    # shellcheck disable=SC2046 # word-split on purpose: zero or two args
    code=$(curl -s -o /dev/null -w '%{http_code}' $(direct_resolve_args "$base") \
      -H "Authorization: Bearer ${pat}" "${base}/v1/capacity" || echo 000)
    if [[ "$code" == "200" ]]; then
      echo "health: ${base} ready"
      return 0
    fi
    sleep 5
  done
  echo "health: ${base} not ready after ${timeout}s" >&2
  return 1
}

# wait_for_dns <hostname> [timeout_s]
# Waits until the hostname resolves to at least one A record.
# Polls the zone's AUTHORITATIVE nameservers, never a recursive resolver.
# Right after `terraform apply` the record can exist at the Cloudflare API
# before the edge serves it. A recursive lookup in that window (the old
# `host`/`nslookup` loop) made 8.8.8.8, 1.1.1.1 and the Mac's resolver each
# cache NXDOMAIN for the zone's negative TTL (1800s). A later retry reached an
# uncached resolver, so this passed, while curl/Go kept failing. Three healthy
# clusters were marked inconclusive, and a suite lookup failed mid-run
# (2026-09-28). Asking the authority means no resolver sees the name before it
# is live.
wait_for_dns() {
  local host="$1" timeout="${2:-300}"
  local deadline=$(( $(date +%s) + timeout ))
  local ns
  ns=$(zone_nameserver "$host")
  while (( $(date +%s) < deadline )); do
    if [[ -n "$ns" ]]; then
      if [[ -n "$(dig +short A "$host" @"$ns" 2>/dev/null | grep -E '^[0-9]+(\.[0-9]+){3}$')" ]]; then
        echo "dns: ${host} resolves at ${ns}"
        return 0
      fi
    elif host "$host" >/dev/null 2>&1; then
      # No NS found (unexpected for our Cloudflare zones): old behaviour.
      echo "dns: ${host} resolves"
      return 0
    fi
    sleep 10
  done
  echo "dns: ${host} did not resolve after ${timeout}s" >&2
  return 1
}

# zone_nameserver <host> — one authoritative nameserver for the zone that
# holds host, found by walking up from host's PARENT until an NS answer
# appears. Never queries host itself: an NXDOMAIN for any type of a
# not-yet-live name is cached for every type, which is the bug this avoids.
zone_nameserver() {
  local name="${1#*.}" ns
  while [[ "$name" == *.* ]]; do
    ns=$(dig +short NS "$name" 2>/dev/null | head -1)
    if [[ -n "$ns" ]]; then
      printf '%s' "${ns%.}"
      return 0
    fi
    name="${name#*.}"
  done
  return 0
}

# wait_for_tls <hostname> [timeout_s]
# Waits until a TLS handshake to :443 succeeds. With LE staging the chain is
# untrusted, so we don't verify here — the suite's UC-09 does chain validation
# against the pinned staging root.
wait_for_tls() {
  local host="$1" timeout="${2:-300}"
  local deadline=$(( $(date +%s) + timeout ))
  while (( $(date +%s) < deadline )); do
    local ip
    ip=$(direct_resolve_ip "$host")
    if echo | openssl s_client -connect "${ip:-$host}:443" -servername "$host" >/dev/null 2>&1; then
      echo "tls: ${host} handshake ok"
      return 0
    fi
    sleep 10
  done
  echo "tls: ${host} handshake failed after ${timeout}s" >&2
  return 1
}

# wait_for_members <base_url> <pat> <expected> [timeout_s]
# Cluster scenarios: wait until /v1/cluster/members lists the expected count.
wait_for_members() {
  local base="$1" pat="$2" expected="$3" timeout="${4:-300}"
  local deadline=$(( $(date +%s) + timeout ))
  local last=0
  while (( $(date +%s) < deadline )); do
    local n
    # shellcheck disable=SC2046
    n=$(curl -sS --max-time 10 $(direct_resolve_args "$base") -H "Authorization: Bearer ${pat}" "${base}/v1/cluster/members" 2>/dev/null \
      | jq -r 'if type == "array" then length else (.members // [] | length) end' 2>/dev/null || echo 0)
    last="$n"
    if [[ "$n" == "$expected" ]]; then
      echo "cluster: ${n} members"
      return 0
    fi
    sleep 5
  done
  echo "cluster: expected ${expected} members, never reached (last ${last})" >&2
  return 1
}

# wait_for_grafana <url> [timeout_s]
# Polls Grafana /api/health until HTTP 200 or timeout.
wait_for_grafana() {
  local url="$1" timeout="${2:-600}"
  local deadline=$(( $(date +%s) + timeout ))
  url="${url%/}"
  while (( $(date +%s) < deadline )); do
    local code
    code=$(curl -s -o /dev/null -w '%{http_code}' "${url}/api/health" || echo 000)
    if [[ "$code" == "200" ]]; then
      echo "grafana: ${url} ready"
      return 0
    fi
    sleep 10
  done
  echo "grafana: ${url} not ready after ${timeout}s" >&2
  return 1
}

# empty_versioned_bucket <bucket> <aws command...>
# Deletes every object version AND every delete marker in a versioned bucket,
# sending the governance-bypass header with each batch, so that a following
# `terraform destroy` can delete the bucket (S3 refuses while any entry is
# left, a delete marker included).
#
# Exists for the S3 Object Lock audit witness (Terraform/audit_witness.tf). Its
# heads are locked versions and the bucket has no force_destroy, on purpose;
# the integration scenarios lock in GOVERNANCE mode for a day (D13), which a
# principal holding s3:BypassGovernanceRetention can lift by sending the
# bypass header with the delete. force_destroy is not known to send it.
#
# One listing page is one batch: S3 returns at most 1000 entries per page,
# versions and markers counted together, which is also DeleteObjects' per-call
# limit. The listing restarts from the top after each batch, since deleted
# entries leave it, so the loop needs no continuation markers and a re-run
# picks up wherever an interrupted one stopped. The batch goes through a file
# because a 1000-key JSON argument passes Linux's 128 KiB limit on one argv
# string. A bucket that is already empty or gone prints nothing.
#
# Returns non-zero, naming the first entry S3 kept and why, when anything
# could not be deleted (a COMPLIANCE lock, credentials without the bypass
# permission); a batch that deletes nothing would otherwise loop forever. The
# round cap is the same guard for a failure that reports success: 1000 rounds
# is a million entries, hundreds of times what a run's witness writes.
empty_versioned_bucket() {
  local bucket="$1"; shift
  local -a awscli=("$@")
  local tmp listing out n refused total=0 rounds=0
  tmp="$(mktemp -d "${TMPDIR:-/tmp}/aerol-empty-bucket.XXXXXX")" || return 1
  while :; do
    rounds=$(( rounds + 1 ))
    if (( rounds > 1000 )); then
      echo "empty s3://${bucket}: still not empty after 1000 batches (${total} entries deleted); something keeps writing to it or a delete is not taking effect" >&2
      rm -rf "$tmp"
      return 1
    fi
    if ! listing="$("${awscli[@]}" s3api list-object-versions --bucket "$bucket" \
        --no-paginate --output json 2>"${tmp}/err")"; then
      if grep -q 'NoSuchBucket' "${tmp}/err"; then
        rm -rf "$tmp"
        return 0
      fi
      echo "empty s3://${bucket}: list-object-versions failed: $(tr '\n' ' ' <"${tmp}/err")" >&2
      rm -rf "$tmp"
      return 1
    fi
    if ! printf '%s' "$listing" | jq -c \
        '{Objects: [((.Versions // [])[], (.DeleteMarkers // [])[]) | {Key, VersionId}], Quiet: true}' \
        >"${tmp}/batch.json"; then
      echo "empty s3://${bucket}: could not read the version listing" >&2
      rm -rf "$tmp"
      return 1
    fi
    n="$(jq '.Objects | length' "${tmp}/batch.json")"
    (( n > 0 )) || break
    if ! out="$("${awscli[@]}" s3api delete-objects --bucket "$bucket" \
        --bypass-governance-retention --delete "file://${tmp}/batch.json" \
        --output json 2>"${tmp}/err")"; then
      echo "empty s3://${bucket}: delete-objects failed: $(tr '\n' ' ' <"${tmp}/err")" >&2
      rm -rf "$tmp"
      return 1
    fi
    # Quiet mode answers with errors only, so an empty answer is success.
    refused="$(printf '%s' "$out" | jq -r \
      '(.Errors // [])[0] | select(. != null) | "\(.Key) version \(.VersionId): \(.Code) \(.Message)"')"
    if [[ -n "$refused" ]]; then
      echo "empty s3://${bucket}: S3 kept ${refused}" >&2
      rm -rf "$tmp"
      return 1
    fi
    total=$(( total + n ))
  done
  rm -rf "$tmp"
  if (( total > 0 )); then
    echo "emptied s3://${bucket}: deleted ${total} object versions and delete markers (governance bypass)"
  fi
  return 0
}
