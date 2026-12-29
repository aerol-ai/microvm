#!/usr/bin/env bash
# run.sh — orchestrate one integration scenario end to end:
#   provision (isolated TF state) -> wait ready -> run suite -> report -> teardown
#
# Usage:
#   integration-tests/run.sh <scenario> [--keep] [--prod-tls] [--metal-on-demand]
#   integration-tests/run.sh <scenario> [--no-disruptive]  # skip node-kill UCs
#   integration-tests/run.sh <scenario> [--bench-only]    # UC-94/UC-95 only (provision if needed)
#   integration-tests/run.sh all       [flags]
#
# Artifact source (plans/integration-test-security.md §4.4). The DEFAULT is now
# a local cross-compile of the working tree, because the security matrix has to
# run against an unmerged branch:
#   (default)         build locally -> publish -> provision from presigned URLs
#   --released        provision from releases/latest (the pre-§4 behaviour)
#   --version <tag>   provision from a pinned release tag (A/B vs known-good)
#   --no-build        reuse the last published build id (fast re-provision)
#
# Scenarios: single-node | single-node-containerd | single-node-wasm |
#            single-node-isolate | single-node-isolate-jail | single-node-isolate-jail-jitless |
#            single-node-private-cloud | local-mode | cluster-3-mixed |
#            cluster-3-mixed-docker | cluster-3-mixed-containerd | cluster-3-mixed-fc |
#            cluster-3-mixed-gvisor | cluster-3-mixed-gvisor-docker |
#            cluster-3-mixed-wasm | cluster-hetero | cluster-hetero-lite |
#            single-node-fc | single-node-fc-arm64 | cluster-arm64
# Security matrix (§6.2): single-node-secrets | single-node-secrets-enterprise |
#            cluster-3-mixed-secrets |
#            cluster-3-mixed-secrets-kms | cluster-3-mixed-secrets-enterprise |
#            cluster-hetero-secrets | cluster-hetero-secrets-kms |
#            cluster-hetero-lite-secrets | cluster-hetero-lite-kms |
#            cluster-3-mixed-bench
# Key custody (plans/customer-key-custody.md): cluster-3-mixed-secrets-vault |
#            cluster-3-mixed-secrets-pkcs11 | cluster-3-mixed-wrapped-kms |
#            cluster-3-mixed-kms-switch | single-node-wrapped-kms
# Ingress proxy routing gate: cluster-3-mixed-routing | cluster-hetero-lite-routing
# Ingress load balancer (UC-356): cluster-3-mixed-lb
# Cluster correctness faults + release-gate tools (UC-470..482, focused): cluster-chaos
#
# Safety: every dangerous input is gated by provision.sh check-safety BEFORE any
# apply. Teardown runs on EXIT/INT/TERM (trap) so a crash can't leak EC2; the
# standalone scripts/integration-reap.sh is the second net.
#
# Prereqs: terraform, yq, jq, go, awscli, curl, openssl. Real AWS creds + a
# populated integration-tests/scenarios/domains.yml + config/secrets.yml.
set -euo pipefail

# Pin this script against edits to the working tree while it is running.
#
# Bash reads a script incrementally, by byte offset. Editing run.sh mid-run
# makes the RUNNING process resume at the wrong offset and misexecute from
# that point on. It surfaced as
#
#   integration-tests/run.sh: line 1508: unexpected EOF while looking for matching `''
#
# on a file `bash -n` accepts and git shows clean — after the same run had
# already reported "expected 8 members, never reached (last 4)". Neither was
# a real finding; the harness was reading its own half-written source, and a
# flagship run was discarded because of it.
#
# exec'ing a temp copy makes the running invocation immune. HERE resolves
# against the ORIGINAL path, so scenarios/, lib/ and reports/ still work.
if [[ -z "${AEROL_RUNSH_PINNED:-}" ]]; then
  _aerol_pin="$(mktemp -t aerol-runsh.XXXXXX)"
  trap 'rm -f "${_aerol_pin}"' EXIT
  cat "${BASH_SOURCE[0]}" >"${_aerol_pin}"
  AEROL_RUNSH_PINNED="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
  export AEROL_RUNSH_PINNED
  exec bash "${_aerol_pin}" "$@"
fi

HERE="$(cd "$(dirname "${AEROL_RUNSH_PINNED:-${BASH_SOURCE[0]}}")" && pwd)"
REPO_ROOT="$(cd "${HERE}/.." && pwd)"
# shellcheck source=lib/common.sh
source "${HERE}/lib/common.sh"
PROVISION="${HERE}/lib/provision.sh"

KEEP=0
PROD_TLS=0
METAL_ON_DEMAND=0
NO_DISRUPTIVE=0
COLLECT_LOGS_ONLY=0
# Artifact source. BUILD_MODE is local|released|version; see the usage block.
BUILD_MODE="local"
PIN_VERSION=""
NO_BUILD=0
BENCH_ONLY=0
DESTROY_ONLY=0
OBS_SNAPSHOT_ONLY=0
UPGRADE_FROM=""
UPGRADE_NODE=0
ADOPT_FROM=""
SCENARIO=""
# PID of the local-mode SSH port-forward, so teardown can reap it. Without this
# the `ssh -fN` forks leak: each leftover keeps local :21212 bound, so the next
# run's forward fails ("Address already in use") and its health probe talks to a
# dead tunnel pointing at a destroyed box for the full 300s timeout.
SSH_TUNNEL_PID=""
# Local port the harness forwards to the seed's 127.0.0.1:21212.
LOCAL_API_PORT=21212

# while/shift rather than `for arg in "$@"`: --version takes a value, which a
# valueless for-loop cannot consume.
while [[ $# -gt 0 ]]; do
  arg="$1"
  case "$arg" in
    --keep) KEEP=1 ;;
    --prod-tls) PROD_TLS=1 ;;
    --metal-on-demand) METAL_ON_DEMAND=1 ;;
    --no-disruptive) NO_DISRUPTIVE=1 ;;
    # Artifact source (§4.4). Mutually exclusive; last one wins, which keeps
    # `make integration-single FLAGS=--released` predictable.
    --released) BUILD_MODE="released"; PIN_VERSION="" ;;
    --version)
      shift
      [[ $# -gt 0 ]] || { echo "--version needs a release tag (e.g. --version v0.7.21)" >&2; exit 2; }
      BUILD_MODE="version"; PIN_VERSION="$1"
      ;;
    --version=*) BUILD_MODE="version"; PIN_VERSION="${arg#--version=}" ;;
    --no-build) NO_BUILD=1 ;;
    # Collect logs from an ALREADY-RUNNING scenario (provisioned earlier with
    # --keep) and exit. No apply, no suite, no teardown — just dump every node's
    # forensics into reports/<scenario>-failure-logs.txt. Use this to iterate on
    # a stuck cluster without paying another bring-up.
    --collect-logs-only) COLLECT_LOGS_ONLY=1 ;;
    # Re-run UC-94/UC-95 against a cluster already provisioned with --keep.
    # Reads integration_targets from TF state; does not apply or destroy.
    --bench-only) BENCH_ONLY=1 ;;
    # Full terraform destroy of a scenario kept up with --keep (VPC, S3, IAM,
    # instances — everything, and clears the TF state). Unlike integration-reap
    # (which only terminates EC2 instances), this is the real cleanup.
    --destroy-only) DESTROY_ONLY=1 ;;
    # Render Grafana dashboard PNGs from a keep-provisioned obs stack and pull
    # them into integration-tests/reports/obs/ (Phase 5 snapshot pipeline).
    --obs-snapshot-only) OBS_SNAPSHOT_ONLY=1 ;;
    # Warm-upgrade release gate: provision on an OLD released tag, upgrade the
    # daemon in place to the local build, and verify the schema migration kept
    # every row. Delegates to upgrade-gate.sh (it orchestrates its own run.sh
    # provision + teardown), so it short-circuits the normal flow below.
    --upgrade-from)
      shift
      [[ $# -gt 0 ]] || { echo "--upgrade-from needs a release tag (e.g. --upgrade-from v0.6.7)" >&2; exit 2; }
      UPGRADE_FROM="$1"
      ;;
    --upgrade-from=*) UPGRADE_FROM="${arg#--upgrade-from=}" ;;
    # With --upgrade-from: upgrade through `sandboxd upgrade node` instead of
    # the install.sh re-run (upgrade-gate.sh --upgrade-node).
    --upgrade-node) UPGRADE_NODE=1 ;;
    # The adopt half of the one-line join gate (plans/kubectl-style-cluster-
    # ops.md §4.4): provision on an OLD tag with the old scripts, move every
    # node to the local build, `sandboxd adopt`, then join a blank node with
    # one line. Delegates to adopt-gate.sh, like --upgrade-from.
    --adopt-from)
      shift
      [[ $# -gt 0 ]] || { echo "--adopt-from needs a release tag (e.g. --adopt-from v0.6.11)" >&2; exit 2; }
      ADOPT_FROM="$1"
      ;;
    --adopt-from=*) ADOPT_FROM="${arg#--adopt-from=}" ;;
    -*) echo "unknown flag: $arg" >&2; exit 2 ;;
    *) SCENARIO="$arg" ;;
  esac
  shift
done
[[ -n "$SCENARIO" ]] || { echo "usage: run.sh <scenario|all> [--keep] [--prod-tls] [--metal-on-demand] [--no-disruptive] [--collect-logs-only] [--bench-only] [--destroy-only] [--obs-snapshot-only] [--released|--version <tag>] [--upgrade-from <tag> [--upgrade-node]] [--adopt-from <tag>] [--no-build]" >&2; exit 2; }
if [[ "$UPGRADE_NODE" == 1 && -z "${UPGRADE_FROM:-}" ]]; then
  echo "--upgrade-node is a way to run the --upgrade-from gate; give --upgrade-from <tag> too" >&2
  exit 2
fi
GATE_ARGS=()
[[ "$UPGRADE_NODE" == 1 ]] && GATE_ARGS+=(--upgrade-node)
# --upgrade-from hands off to the warm-upgrade gate before any normal
# provisioning. It runs its own old-tag provision and teardown, so returning
# here afterwards would double-provision; exec replaces this process.
if [[ -n "${UPGRADE_FROM:-}" ]]; then
  if [[ "$KEEP" == 1 ]]; then
    exec "${HERE}/upgrade-gate.sh" "$SCENARIO" --from "$UPGRADE_FROM" --keep ${GATE_ARGS[@]+"${GATE_ARGS[@]}"}
  else
    exec "${HERE}/upgrade-gate.sh" "$SCENARIO" --from "$UPGRADE_FROM" ${GATE_ARGS[@]+"${GATE_ARGS[@]}"}
  fi
fi
if [[ -n "${ADOPT_FROM:-}" ]]; then
  if [[ "$KEEP" == 1 ]]; then
    exec "${HERE}/adopt-gate.sh" "$SCENARIO" --from "$ADOPT_FROM" --keep
  else
    exec "${HERE}/adopt-gate.sh" "$SCENARIO" --from "$ADOPT_FROM"
  fi
fi
# A pinned tag and "reuse the last local build" describe different artifact
# sources; silently honouring one would provision something the operator did
# not ask for.
if [[ "$BUILD_MODE" != "local" && "$NO_BUILD" == "1" ]]; then
  echo "--no-build only applies to the default local-build mode (got --${BUILD_MODE})" >&2
  exit 2
fi
# Reject shell metacharacters so a polluted SCENARIO env (or make injection)
# cannot turn one run.sh invocation into multiple shell commands.
if [[ "$SCENARIO" == *[$';#&|<>']* ]] || [[ "$SCENARIO" == *$'\n'* ]]; then
  echo "scenario name contains unsafe shell characters (refusing: ${SCENARIO})" >&2
  exit 2
fi

# The suite resolves the freshly leased hostname. Go's default resolver on
# macOS goes through the system cache, which can hold an NXDOMAIN from before
# the record existed for 30 minutes (see direct_resolve_args in lib/common.sh).
# The pure-Go resolver queries the nameservers directly.
export GODEBUG="netdns=go${GODEBUG:+,${GODEBUG}}"

DOMAINS_FILE="${HERE}/scenarios/domains.yml"
CONFIG_CLUSTER="${REPO_ROOT}/config/cluster.yml"

# AWS access config (profile, region, ssh_key_name, etc.) is reused from the
# operator's existing config/terraform.tfvars — chained FIRST so the scenario
# var-file (chained second) overrides only topology/identity/tags/cert-storage.
# Terraform applies multiple -var-file in order, last value wins per variable.
PROD_TFVARS="${REPO_ROOT}/config/terraform.tfvars"

# uses_module_url: the scenario provisions through the module fetched by URL
# (its caps list module-url), not through Terraform/root.
uses_module_url() {
  local caps="${HERE}/scenarios/${1}.caps.yml"
  [[ -f "$caps" ]] && [[ "$(yq -r '.capabilities | contains(["module-url"])' "$caps")" == "true" ]]
}

# tf_root echoes the root module directory Terraform runs in for a scenario.
# Terraform/ is a module, used by URL (plans/kubectl-style-cluster-ops.md
# §7). Terraform/root is the root a checkout runs: it calls the module by
# path and passes every variable through, so every scenario renders the same
# user data it did when Terraform/ was the root. A module-url scenario runs
# a root of its own, made by prepare_module_root.
tf_root() {
  if uses_module_url "$1"; then
    printf '%s\n' "${HERE}/.tf/${1}/root"
  else
    printf '%s\n' "${REPO_ROOT}/Terraform/root"
  fi
}

# prepare_module_root makes a module-url scenario's root: a folder of .tf
# files only, whose module block fetches Terraform/ by git URL, the way an
# operator with no checkout uses it. Nothing in it points back into the
# repo: config_dir is passed as an absolute path, and the module brings its
# own templates. It is Terraform/root's files without the moved blocks (a
# new root has no old state to move) and with one_line_join left to the
# module's default.
#
# The URL is AEROL_TF_MODULE_SOURCE when set (for example
# git::https://github.com/aerol-ai/microvm//Terraform?ref=v0.6.13 once a
# release has it). Otherwise it is a bare clone of this checkout's current
# branch at its COMMITTED head, so commit Terraform/ changes before a run.
prepare_module_root() {
  local scenario="$1"
  local sdir="${HERE}/.tf/${scenario}"
  local root="${sdir}/root"
  local src="${AEROL_TF_MODULE_SOURCE:-}"
  if [[ -z "$src" ]]; then
    local bare="${sdir}/module.git" ref
    ref="$(git -C "$REPO_ROOT" symbolic-ref --short -q HEAD || true)"
    [[ -n "$ref" ]] || ref="itest-${scenario}"
    rm -rf "$bare"
    mkdir -p "$sdir"
    git init -q --bare "$bare"
    git -C "$REPO_ROOT" push -q --force "$bare" "HEAD:refs/heads/${ref}"
    src="git::file://${bare}//Terraform?ref=${ref}"
  fi
  # A stale download of the module would hide a new commit under the same ref.
  rm -rf "$root" "${sdir}/modules"
  mkdir -p "$root"
  local f
  for f in backend.tf providers.tf versions.tf variables.tf outputs.tf; do
    cp "${REPO_ROOT}/Terraform/root/${f}" "${root}/${f}"
  done
  awk -v src="$src" '$0 == "  source = \"../\"" { print "  source = \"" src "\""; next } { print }' \
    "${REPO_ROOT}/Terraform/root/main.tf" > "${root}/main.tf"
  if ! grep -qF "source = \"${src}\"" "${root}/main.tf"; then
    echo "module-url: could not set the module source in ${root}/main.tf" >&2
    return 1
  fi
  cat > "${root}/join.tf" <<'EOF'
# null leaves one_line_join to the module's default: one-line joins.
variable "one_line_join" {
  type    = bool
  default = null
}
EOF
  echo "module-url: ${scenario} runs the module from ${src}"
}

# tf_varfile_args echoes the ordered -var-file flags shared by apply + destroy.
# When run_one has emitted a persistent-cert-store override for this scenario
# (see emit_cert_storage_tfvars), it is chained LAST so its
# caddy_shared_cert_storage wins over the scenario file's — Terraform applies
# multiple -var-file in order, last value wins. Absent (operator never ran
# `make integration-cert-store-init`, or a non-TLS scenario) → nothing extra is
# appended and the committed behaviour is preserved. Kept in tf_varfile_args so
# apply AND teardown/destroy see the identical variable set.
tf_varfile_args() {
  local scenario="$1"
  printf -- '-var-file=%s -var-file=%s' "$PROD_TFVARS" "${HERE}/scenarios/${scenario}.tfvars"
  local cert_tfvars="${HERE}/.tf/${scenario}/cert-storage.tfvars"
  [[ -f "$cert_tfvars" ]] && printf -- ' -var-file=%s' "$cert_tfvars"
  local admin_tfvars="${HERE}/.tf/${scenario}/admin-cidrs.tfvars"
  [[ -f "$admin_tfvars" ]] && printf -- ' -var-file=%s' "$admin_tfvars"
  local guard_tfvars="${HERE}/.tf/${scenario}/node-guard.tfvars"
  [[ -f "$guard_tfvars" ]] && printf -- ' -var-file=%s' "$guard_tfvars"
  # Locally-built artifact URLs (§4.4), chained LAST so they override any
  # sandboxd_url/install_script_url a scenario file happens to pin. Written by
  # prepare_artifacts before apply and deliberately LEFT ON DISK afterwards, so
  # the teardown/destroy that shares this function sees the identical variable
  # set it applied with.
  local artifacts_tfvars="${HERE}/.tf/${scenario}/artifacts.tfvars"
  [[ -f "$artifacts_tfvars" ]] && printf -- ' -var-file=%s' "$artifacts_tfvars"
  # Operator escape hatch, chained LAST so it wins over everything above.
  # Hand-written and never generated: it is how a scenario is exercised with a
  # variable that does not have a committed scenario file yet (e.g. proving
  # secret_kms_enabled boots before T10 creates the KMS scenario pairs). Lives
  # under .tf/ so it is gitignored and cannot be mistaken for a committed
  # scenario, and it is read by BOTH apply and destroy like the others.
  local override_tfvars="${HERE}/.tf/${scenario}/override.tfvars"
  [[ -f "$override_tfvars" ]] && printf -- ' -var-file=%s' "$override_tfvars"
}

# artifacts_tfvars_path echoes where prepare_artifacts writes (and the var-file
# chain reads) one scenario's artifact URL overrides.
artifacts_tfvars_path() {
  printf '%s\n' "${HERE}/.tf/${1}/artifacts.tfvars"
}

# on_demand_tfvar maps the --metal-on-demand flag to the force_on_demand TF var
# (flips firecracker bare-metal nodes off spot; cheap t3 spot nodes unaffected).
on_demand_tfvar() {
  [[ "$METAL_ON_DEMAND" == "1" ]] && echo "true" || echo "false"
}

# deploy_obs_tfvar mirrors the scenario observability capability into Terraform's
# deploy_obs var (dedicated obs EC2 outside var.nodes).
deploy_obs_tfvar() {
  local caps_file="$1"
  if yq -r '.capabilities | contains(["observability"])' "$caps_file" | grep -q true; then
    echo "true"
  else
    echo "false"
  fi
}

# api_lb_tfvar mirrors the scenario api-load-balancer capability into
# Terraform's api_load_balancer var, so the capability that gates UC-356 and
# the balancer it needs cannot disagree. Passed on every apply AND destroy,
# like deploy_obs: an operator's terraform.tfvars cannot put a balancer under
# scenarios that do not ask for one, or leave one out of the scenario that does.
api_lb_tfvar() {
  local caps_file="$1"
  if yq -r '.capabilities | contains(["api-load-balancer"])' "$caps_file" | grep -q true; then
    echo "nlb"
  else
    echo "none"
  fi
}

# T7 resolved 2026-07-19: 5×c5.metal workers + 2×m6i.large ingress + 3×t3.medium
# servers + m6i.large obs (~$21/hr). Kept as a cost acknowledgement gate — set
# AEROL_HETERO_OBS_T7_OK=1 (Makefile does) to proceed; unset still warns loudly.
acknowledge_hetero_obs_t7() {
  local scenario="$1"
  if [[ "$scenario" != "cluster-hetero-benchmark-with-obs" ]]; then
    return 0
  fi
  if [[ "${AEROL_HETERO_OBS_T7_OK:-}" == "1" ]]; then
    echo "hetero-obs T7 acknowledged: 5×c5.metal workers, ~\$21/hr / ~\$63–84 per 3–4h soak" >&2
    return 0
  fi
  echo "WARNING: ${scenario} costs ~\$21/hr (5×c5.metal). Set AEROL_HETERO_OBS_T7_OK=1 to acknowledge (Makefile target does)." >&2
  exit 2
}

# prod_sets_admin_cidrs: the operator's own tfvars name who may reach SSH and
# the API, and the harness leaves that alone.
prod_sets_admin_cidrs() {
  grep -qE '^[[:space:]]*admin_allowed_cidrs[[:space:]]*=' "$PROD_TFVARS" 2>/dev/null
}

# emit_admin_cidrs_tfvars gives Terraform's required admin_allowed_cidrs this
# runner's public address when the operator's tfvars leave it unset, so a
# scenario's SSH and API answer this machine and not the whole internet. It is
# re-learned every run, so a kept stack follows a runner that changed networks;
# the last file stands when the address can't be learned.
emit_admin_cidrs_tfvars() {
  local sdir="$1" ip
  local out="${sdir}/admin-cidrs.tfvars"
  if prod_sets_admin_cidrs; then
    rm -f "$out"
    return 0
  fi
  ip=$(curl -fsS --max-time 10 https://checkip.amazonaws.com 2>/dev/null | tr -d '[:space:]') || ip=""
  if [[ ! "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    if [[ -f "$out" ]]; then
      echo "admin CIDRs: cannot learn this runner's public address; keeping $(tr -d '\n' < "$out")" >&2
      return 0
    fi
    echo "admin CIDRs: cannot learn this runner's public address; set admin_allowed_cidrs in $PROD_TFVARS" >&2
    return 1
  fi
  printf 'admin_allowed_cidrs = ["%s/32"]\n' "$ip" > "$out"
  echo "admin CIDRs: SSH and the API open to this runner only (${ip}/32)"
}

# emit_node_guard_tfvars writes ${sdir}/node-guard.tfvars: the cost guard
# every node of this run carries (#2395). Its early_user_data is
# `shutdown -h +<minutes>`, the first thing each bootstrap runs, so the
# timer starts even when the bootstrap then fails, and even when this
# runner has died before it could reach the node. Its
# instance_initiated_shutdown_behavior is terminate, so the guard ends the
# node: a stopped node would keep its volume and the stack. A stop through
# the EC2 API (the disruptive tests) is not an OS shutdown and still stops.
#
# The minutes are AEROL_NODE_GUARD_MIN, else the scenario's ttl tag in
# hours (the age scripts/integration-reap.sh terminates at), else 4 hours.
# 0 turns the guard off. The file is the same on every run of a scenario,
# so a kept stack applied again keeps its nodes; applied with other
# minutes, every node is replaced (user_data_replace_on_change).
emit_node_guard_tfvars() {
  local scenario_tfvars="$1" sdir="$2" min ttl
  local out="${sdir}/node-guard.tfvars"
  min="${AEROL_NODE_GUARD_MIN:-}"
  if [[ -z "$min" ]]; then
    ttl=$(sed -nE 's/^[[:space:]]*ttl[[:space:]]*=[[:space:]]*"([0-9]+)".*/\1/p' "$scenario_tfvars" | head -n 1)
    min=$(( ${ttl:-4} * 60 ))
  fi
  if [[ ! "$min" =~ ^[0-9]+$ ]]; then
    echo "node guard: AEROL_NODE_GUARD_MIN must be whole minutes, not '${min}'" >&2
    return 1
  fi
  mkdir -p "$sdir"
  if (( min == 0 )); then
    printf '# AEROL_NODE_GUARD_MIN=0: no cost guard on the nodes.\n' > "$out"
    echo "node guard: off (AEROL_NODE_GUARD_MIN=0)"
    return 0
  fi
  {
    printf 'default_early_user_data              = "shutdown -h +%d"\n' "$min"
    printf 'instance_initiated_shutdown_behavior = "terminate"\n'
  } > "$out"
  echo "node guard: every node terminates itself ${min} minutes after boot"
}

# emit_cert_storage_tfvars writes the persistent BYO cert-store override for a
# TLS-bearing scenario into ${sdir}/cert-storage.tfvars (picked up by
# tf_varfile_args). It points every domain scenario at the ONE cross-run bucket
# created by `provision.sh cert-store-init`, so a leased-domain wildcard cert is
# reused instead of re-issued each run.
#
# Why this beats the scenarios' own caddy_shared_cert_storage:
#   - single-node/*.tfvars disable sharing ("nothing to share WITH"), and the
#     cluster scenarios use MANAGED mode — whose bucket + encryption key are
#     freshly generated per apply and DESTROYED on teardown. Either way the
#     cert never survives a run, so every run re-issues.
#   - BYO mode here targets a bucket that lives OUTSIDE scenario state (no
#     aws_s3_bucket resource — Terraform/iam.tf count=0 in byo), so the
#     per-scenario `terraform destroy` cannot wipe it. certmagic-s3 keys certs
#     by <prefix>/certificates/<acme-issuer>/<domain>, so the finite domain
#     pool maps to stable paths (reuse), and staging vs --prod-tls runs never
#     collide (different issuer dir).
#
# No-op — and thus the committed behaviour is preserved — when: the scenario
# is non-TLS (caps_domain != true, e.g. local-mode), secrets.yml is absent, or
# the caddy_cert_store block is unpopulated (operator never bootstrapped).
emit_cert_storage_tfvars() {
  local scenario="$1" sdir="$2" caps_domain="$3"
  local out="${sdir}/cert-storage.tfvars"
  # Always clear a stale file first: a scenario that flips TLS off, or a run
  # after the operator emptied the block, must not keep re-applying an old
  # override on teardown.
  rm -f "$out"
  [[ "$caps_domain" == "true" ]] || return 0

  local secrets="${REPO_ROOT}/config/secrets.yml"
  [[ -f "$secrets" ]] || return 0

  local bucket region key prefix
  bucket=$(yq -r '.caddy_cert_store.bucket // ""' "$secrets")
  region=$(yq -r '.caddy_cert_store.region // ""' "$secrets")
  key=$(yq -r '.caddy_cert_store.encryption_key // ""' "$secrets")
  prefix=$(yq -r '.caddy_cert_store.prefix // "itest-caddy-certs"' "$secrets")

  # Terraform's byo validation requires all three; a half-filled block falls
  # back cleanly to the scenario default rather than erroring the apply.
  if [[ -z "$bucket" || -z "$region" || -z "$key" ]]; then
    return 0
  fi

  mkdir -p "$sdir"
  # base64 keys use only [A-Za-z0-9+/=]; none are HCL-interpolation triggers, so
  # a plain double-quoted string is safe. File is 0600 (holds the enc key) and
  # lives under integration-tests/.tf/ (gitignored).
  cat > "$out" <<EOF
# GENERATED by run.sh from config/secrets.yml → caddy_cert_store. Do not edit.
# Persistent cross-run cert store: leased-domain wildcard certs are fetched
# from S3 instead of re-issued each run. See integration-tests/README.md.
caddy_shared_cert_storage = {
  enabled        = true
  mode           = "byo"
  bucket         = "${bucket}"
  region         = "${region}"
  endpoint       = ""
  prefix         = "${prefix}"
  access_key     = ""
  secret_key     = ""
  encryption_key = "${key}"
}
EOF
  chmod 600 "$out"
  echo "cert-store: ${scenario} reuses s3://${bucket}/${prefix} (byo, region ${region})"
}

# witness_bucket_of echoes the scenario's S3 Object Lock audit-witness bucket
# from its own Terraform state, or nothing when the scenario has none (the
# common case) or never applied. Read from state, never recomputed: the name
# ends in a random suffix.
witness_bucket_of() {
  local scenario="$1" bucket
  bucket=$(TF_DATA_DIR="${REPO_ROOT}/integration-tests/.tf/${scenario}" \
    terraform -chdir="$(tf_root "$scenario")" output -raw audit_witness_bucket 2>/dev/null) || bucket=""
  # A bucket name or nothing: a terraform warning must never reach the aws
  # CLI as a bucket to empty.
  if [[ "$bucket" =~ ^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$ ]]; then
    printf '%s\n' "$bucket"
  fi
}

# empty_witness_bucket empties a scenario's witness bucket so that
# `terraform destroy` can delete it (D13). The bucket deliberately has no
# force_destroy; lib/common.sh's empty_versioned_bucket says why the harness
# has to do it. It runs as the identity Terraform provisioned with: the same
# profile and region, from the same var-file chain.
empty_witness_bucket() {
  local scenario="$1" bucket="$2" profile region
  local -a chain=("$PROD_TFVARS" "${HERE}/scenarios/${scenario}.tfvars" "${HERE}/.tf/${scenario}/override.tfvars")
  profile=$(tfvar_from_files aws_profile "${chain[@]}")
  region=$(tfvar_from_files aws_region "${chain[@]}")
  local -a awscli=(aws --region "${region:-us-east-1}")
  if [[ -n "$profile" ]]; then
    awscli+=(--profile "$profile")
  fi
  if empty_versioned_bucket "$bucket" "${awscli[@]}"; then
    return 0
  fi
  cat >&2 <<EOF
teardown: could not empty the audit-witness bucket s3://${bucket}, so terraform
  destroy cannot delete it; everything else in ${scenario} is still destroyed.
  Its objects are Object Lock versions. The integration scenarios lock in
  GOVERNANCE mode, which these AWS credentials can lift only with
  s3:ListBucketVersions, s3:DeleteObjectVersion and
  s3:BypassGovernanceRetention on the bucket. A COMPLIANCE lock lifts for
  nobody until it expires (witness_lock_days). Fix that, then run:
    integration-tests/run.sh ${scenario} --destroy-only
  which empties the bucket before it destroys what is left.
EOF
  return 1
}

# tf_init_for_teardown points the scenario's data dir at its root and state
# before a teardown reads outputs or destroys. A --destroy-only run may find
# the data dir set up for another root: a stack kept from before
# Terraform/root, or a module-url root that is gone. Init is idempotent, and
# Terraform/root's moved blocks carry an old stack's state into the module
# before the destroy plans.
tf_init_for_teardown() {
  local scenario="$1"
  if uses_module_url "$scenario" && [[ ! -f "$(tf_root "$scenario")/main.tf" ]]; then
    prepare_module_root "$scenario" || return 1
  fi
  TF_DATA_DIR="${REPO_ROOT}/integration-tests/.tf/${scenario}" \
    terraform -chdir="$(tf_root "$scenario")" init -reconfigure -input=false \
    -backend-config="key=integration/${scenario}/terraform.tfstate" >/dev/null
}

# destroy_scenario runs terraform destroy with the exact variable set the
# scenario applied with.
destroy_scenario() {
  local scenario="$1"
  # A stack applied before the harness wrote admin-cidrs.tfvars has none on
  # disk; the destroy needs the required variable set, not a real address.
  local admin=()
  if ! prod_sets_admin_cidrs && [[ ! -f "${REPO_ROOT}/integration-tests/.tf/${scenario}/admin-cidrs.tfvars" ]]; then
    admin=(-var='admin_allowed_cidrs=["127.0.0.1/32"]')
  fi
  # shellcheck disable=SC2046
  TF_DATA_DIR="${REPO_ROOT}/integration-tests/.tf/${scenario}" \
    terraform -chdir="$(tf_root "$scenario")" destroy -auto-approve -input=false \
    $(tf_varfile_args "$scenario") ${admin[@]+"${admin[@]}"} \
    $(download_mirror_tfvar_args) \
    -var="config_dir=${REPO_ROOT}/integration-tests/.tf/${scenario}/config" \
    -var="force_on_demand=$(on_demand_tfvar)" \
    -var="deploy_obs=$(deploy_obs_tfvar "${HERE}/scenarios/${scenario}.caps.yml")" \
    -var="api_load_balancer=$(api_lb_tfvar "${HERE}/scenarios/${scenario}.caps.yml")"
}

teardown() {
  local scenario="$1"
  # Always reap the SSH tunnel, even under --keep: the forward is a local
  # process tied to THIS run, not infra, and a survivor would block the next
  # run's bind on :21212.
  if [[ -n "$SSH_TUNNEL_PID" ]]; then
    kill "$SSH_TUNNEL_PID" 2>/dev/null || true
    SSH_TUNNEL_PID=""
  fi
  if [[ "$KEEP" == "1" ]]; then
    echo "--keep set: leaving ${scenario} infra up. Reap later with: make integration-reap"
    return
  fi
  echo "teardown: destroying ${scenario}"
  # A witness bucket is emptied before the destroy and, if the destroy then
  # fails, once more before a second destroy. The nodes keep shipping heads
  # until the destroy terminates them, so a version can land between the
  # first emptying and the bucket's deletion; by the second pass the
  # instances and their role grants are gone and nothing can write to it.
  # A failed first emptying is not retried: it already said why.
  local witness emptied=0 destroyed=0
  tf_init_for_teardown "$scenario" ||
    echo "teardown: terraform init for ${scenario} failed; the destroy below may fail too" >&2
  witness=$(witness_bucket_of "$scenario")
  if [[ -n "$witness" ]] && empty_witness_bucket "$scenario" "$witness"; then
    emptied=1
  fi
  if destroy_scenario "$scenario"; then
    destroyed=1
  elif [[ "$emptied" == "1" ]] && empty_witness_bucket "$scenario" "$witness"; then
    echo "teardown: destroying ${scenario} again, now that nothing is left to write to s3://${witness}"
    if destroy_scenario "$scenario"; then
      destroyed=1
    fi
  fi
  if [[ "$destroyed" == "1" ]]; then
    rm -f "${REPO_ROOT}/integration-tests/.tf/${scenario}/.leased-domain"
    release_scenario_claim "$scenario"
  else
    echo "teardown: destroy returned non-zero for ${scenario} — run 'make integration-reap'" >&2
  fi
}

# lease_domain picks a RANDOM test domain from the pool for fresh runs, never
# repeating the previous fresh pick. Reusing one name re-requests the same cert
# set and trips Let's Encrypt's duplicate-certificate limit (5 identical
# sets/week); random selection spreads fresh infra across the pool. Kept runs
# must not rotate, though: changing the domain of an existing cluster rewrites
# DNS, Caddy, and bootstrap user-data and can leave the kept state half-mutated.
# domains_in_use lists the domains other scenarios are currently holding.
#
# .leased-domain IS the lease record — it is written per scenario and lives
# as long as that scenario's .tf dir does. $1 is this scenario's own pin
# path, which is excluded so a kept scenario can re-lease what it already
# holds.
#
# Pins are read from EVERY worktree of this clone, not just REPO_ROOT's.
# Parallel lanes and agent sessions each run from their own worktree, and
# each keeps its pins under its own .tf, so a lease that read only its own
# tree handed out a domain another worktree was live on (2026-11-07: two
# stacks behind one name, its A records round-robined between two ingresses,
# and the suite saw "sandbox not found" and 401 invalid_signature). A worktree
# whose run.sh predates this still reads only its own pins.
domains_in_use() {
  local own="${1:-}" pins
  pins=$(domain_pins "$own") || return 1
  printf '%s\n' "$pins" | cut -d' ' -f1
}

# domain_pins prints "<domain> <pin path>" for every pin held in any worktree
# of this clone, except $1 (this scenario's own pin).
domain_pins() {
  local own="${1:-}" root f roots
  roots=$(worktree_roots) || return 1
  while IFS= read -r root; do
    for f in "$root"/integration-tests/.tf/*/.leased-domain; do
      [[ -f "$f" ]] || continue
      [[ -n "$own" && "$f" == "$own" ]] && continue
      printf '%s %s\n' "$(tr -d '[:space:]' < "$f")" "$f"
    done
  done <<<"$roots"
}

# in_git_checkout is true when REPO_ROOT is a clone (.git is a directory) or
# one of its worktrees (.git is a file).
in_git_checkout() {
  [[ -e "${REPO_ROOT}/.git" ]]
}

# worktree_roots prints REPO_ROOT first (so its pins keep the exact paths the
# own-pin check compares against), then every other existing worktree of this
# clone, once each. Outside a git checkout (a test tree) it is REPO_ROOT alone.
# Inside one, a failed `git worktree list` is an error, never "no other
# worktrees": it used to be swallowed (`|| true`), and then a lease or claim
# read only its own tree and could take a domain or scenario another worktree
# held.
worktree_roots() {
  local self wt list
  printf '%s\n' "$REPO_ROOT"
  in_git_checkout || return 0
  if ! list=$(git -C "$REPO_ROOT" worktree list --porcelain); then
    echo "git worktree list failed in ${REPO_ROOT}; cannot see the other worktrees' pins and claims" >&2
    return 1
  fi
  self=$(cd "$REPO_ROOT" && pwd -P)
  sed -n 's/^worktree //p' <<<"$list" |
    while IFS= read -r wt; do
      [[ -d "$wt" ]] || continue
      [[ "$(cd "$wt" && pwd -P)" == "$self" ]] && continue
      printf '%s\n' "$wt"
    done
}

# The lease lock spans "read every pin" to "write ours", so two runs started
# in the same second cannot both pick the one free domain. It lives in the
# clone's shared git dir, which every worktree sees. What makes a run the
# holder is creating the lock's owner file with noclobber: bash opens it with
# O_CREAT|O_EXCL itself, so exactly one run makes it (macOS has no flock).
# mkdir alone is not enough: uutils coreutils' mkdir, the default on Ubuntu
# 26.04 and on the CI runners, lets two calls racing on one path both succeed
# (580 of 1,500 rounds of four racing mkdirs, against 0 for GNU mkdir), and
# two worktrees then leased one domain (CI, 2026-11-15). The lock stays a
# directory, made with mkdir first, so a run.sh that predates the owner file
# still sees it as held. Inside a git checkout a failed
# `rev-parse --git-common-dir` is an error: it used to fall back to a lock
# under this worktree's own .tf, which no other worktree takes, so two runs
# could both hold "the" lock.
#
# A lease holds the lock for well under a second. Its holder writes
# "<pid> <host>" to an owner file inside it (the pid of the shell holding the
# lock, see lease_lock_acquire), and a lock whose holder is no
# longer running on this host was left by a run killed mid-lease and is
# cleared at once. A lock with no owner file (one just made, or one an older
# run.sh made) is cleared only once it is over a minute old. Using the
# holder's pid, not the clock, means a clock that jumps forward cannot make a
# live lock look old. A stale lock is cleared under a second lock, the
# breaker (a file, made with noclobber too), so two runs can never both decide
# one lock is stale and the second delete the fresh lock the first one just
# took.
lease_lock_path() {
  local gitdir
  if ! in_git_checkout; then
    echo "${REPO_ROOT}/integration-tests/.tf/.domain-lease.lock"
    return 0
  fi
  if ! gitdir=$(git -C "$REPO_ROOT" rev-parse --git-common-dir) || [[ -z "$gitdir" ]]; then
    echo "domain lease: git rev-parse --git-common-dir failed in ${REPO_ROOT}; refusing to lease without the lock every worktree shares" >&2
    return 1
  fi
  [[ "$gitdir" == /* ]] || gitdir="${REPO_ROOT}/${gitdir}"
  echo "${gitdir}/aerol-itest-domain-lease.lock"
}

# lease_lock_stale is true when the lock at $1 was left by a run that is gone.
lease_lock_stale() {
  local lock="$1" pid="" host=""
  if [[ -f "${lock}/owner" ]]; then
    read -r pid host < "${lock}/owner" 2>/dev/null || true
    if [[ "$pid" =~ ^[0-9]+$ && "$host" == "$(uname -n)" ]]; then
      # kill -0 also fails for a live process of another user; every run of
      # one clone is the same user, so that case does not come up.
      ! kill -0 "$pid" 2>/dev/null
      return
    fi
  fi
  [[ -n "$(find "$lock" -maxdepth 0 -mmin +1 2>/dev/null)" ]]
}

lease_lock_acquire() {
  local lock tries=0 me
  lock=$(lease_lock_path) || return 1
  mkdir -p "$(dirname "$lock")"
  # The holder is this shell, which may be a subshell: a lease runs inside
  # run_one's $(…), so $$ would name the parent run.sh, which outlives a
  # lease subshell that died mid-lease, and the lock would look live for the
  # whole run. BASHPID (bash 4+) names the subshell itself. bash 3.2 has no
  # BASHPID and records $$: there, a lease subshell that died mid-lease
  # leaves a lock that clears once its run.sh exits.
  me="${BASHPID:-$$} $(uname -n)"
  until mkdir "$lock" 2>/dev/null && (set -o noclobber && printf '%s\n' "$me" > "${lock}/owner") 2>/dev/null; do
    if lease_lock_stale "$lock"; then
      # Only the breaker's holder may clear a lock, and it checks again with
      # the breaker held, when nobody else can swap the lock under it. A
      # breaker over a minute old was left by a run killed mid-clear.
      if (set -o noclobber && : > "${lock}.break") 2>/dev/null; then
        if lease_lock_stale "$lock"; then
          rm -f "${lock}/owner"
          rmdir "$lock" 2>/dev/null || true
        fi
        rm -f "${lock}.break"
        continue
      elif [[ -n "$(find "${lock}.break" -maxdepth 0 -mmin +1 2>/dev/null)" ]]; then
        rm -f "${lock}.break"
        continue
      fi
    fi
    tries=$((tries + 1))
    if [[ "$tries" -gt 1800 ]]; then
      echo "domain lease: ${lock} is still held after 3 minutes; remove it by hand if no run is leasing" >&2
      return 1
    fi
    sleep 0.1
  done
  LEASE_LOCK="$lock"
}

lease_lock_release() {
  if [[ -n "${LEASE_LOCK:-}" ]]; then
    rm -f "${LEASE_LOCK}/owner"
    rmdir "$LEASE_LOCK" 2>/dev/null || true
  fi
  LEASE_LOCK=""
}

# One worktree at a time may work on a scenario name. Every worktree of the
# clone uses the same Terraform state key for a scenario
# (integration/<scenario>/terraform.tfstate) and the same cluster name, so a
# second worktree that ran, kept or destroyed the scenario would apply over,
# or destroy, the first one's live stack. A run claims the name in
# .tf/<scenario>/.state-claim before anything is applied, and teardown drops
# the claim with the pin once the destroy succeeds; a kept stack keeps both.
# A domain pin in another worktree counts as a claim too, so a stack started
# by a run.sh from before claims existed still blocks.

# scenario_holders prints the claim and pin files other worktrees hold for $1.
scenario_holders() {
  local scenario="$1" root f first=1 roots
  roots=$(worktree_roots) || return 1
  while IFS= read -r root; do
    if [[ "$first" == "1" ]]; then
      first=0 # REPO_ROOT itself: our own claim never blocks us
      continue
    fi
    for f in "${root}/integration-tests/.tf/${scenario}/.state-claim" \
      "${root}/integration-tests/.tf/${scenario}/.leased-domain"; do
      if [[ -f "$f" ]]; then
        printf '%s\n' "$f"
      fi
    done
  done <<<"$roots"
}

# refuse_if_scenario_held returns 1, saying why, when another worktree holds $1.
refuse_if_scenario_held() {
  local scenario="$1" holders
  if ! holders=$(scenario_holders "$scenario"); then
    echo "scenario ${scenario}: could not read the other worktrees' claims, so this run will not touch integration/${scenario}/terraform.tfstate" >&2
    return 1
  fi
  [[ -z "$holders" ]] && return 0
  echo "scenario ${scenario}: another worktree holds it, so this run will not touch integration/${scenario}/terraform.tfstate:" >&2
  sed 's/^/  /' <<<"$holders" >&2
  echo "  Every worktree shares that state, so running, keeping or destroying ${scenario} here would act on that stack." >&2
  echo "  Run it from that worktree or wait for it to finish. If its stack is already gone, run" >&2
  echo "  'integration-tests/run.sh ${scenario} --destroy-only' in that worktree, or delete the file." >&2
  return 1
}

# claim_scenario checks and writes the claim under the lease lock, so two
# worktrees that start the same scenario together cannot both get it.
claim_scenario() {
  local scenario="$1"
  local sdir="${REPO_ROOT}/integration-tests/.tf/${scenario}"
  lease_lock_acquire || return 1
  if ! refuse_if_scenario_held "$scenario"; then
    lease_lock_release
    return 1
  fi
  mkdir -p "$sdir"
  printf 'worktree=%s\nstate_key=integration/%s/terraform.tfstate\nsince=%s\n' \
    "$REPO_ROOT" "$scenario" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "${sdir}/.state-claim"
  lease_lock_release
}

release_scenario_claim() {
  rm -f "${REPO_ROOT}/integration-tests/.tf/${1}/.state-claim"
}

if [[ "$DESTROY_ONLY" == "1" ]]; then
  # Another worktree's live stack sits behind the same state key; destroying
  # from here would destroy it.
  refuse_if_scenario_held "$SCENARIO" || exit 1
  # Fast path: teardown() returns early when KEEP=1; force a real destroy here.
  KEEP=0
  teardown "$SCENARIO"
  exit 0
fi

lease_domain() {
  local own_pin="${1:-}"
  local n last idx i cand in_use
  local lease_file="${REPO_ROOT}/integration-tests/.tf/.domain-lease"
  n=$(yq -r '.itest.domains | length' "$DOMAINS_FILE")
  [[ "$n" =~ ^[0-9]+$ && "$n" -gt 0 ]] || { echo "domains pool empty in $DOMAINS_FILE" >&2; return 1; }
  last=-1
  [[ -f "$lease_file" ]] && last=$(cat "$lease_file" 2>/dev/null || echo -1)
  [[ "$last" =~ ^-?[0-9]+$ ]] || last=-1

  # A domain held by another scenario is NOT a candidate. Without this the
  # picker only avoided the PREVIOUS pick, so with one scenario mid-run on
  # sandbox.penify.dev a second run leased the same hostname — which, had it
  # reached the DNS stage, would have repointed a LIVE scenario's A/CNAME
  # records at its own ingress and corrupted that run invisibly. The pool has
  # 3 entries and the matrix has 6 scenarios, so overlap is the normal
  # condition whenever two runs are in flight, not an edge case.
  in_use="$(domains_in_use "$own_pin")" || return 1

  idx=$(( RANDOM % n ))
  if [[ "$n" -gt 1 && "$idx" -eq "$last" ]]; then
    idx=$(( (idx + 1) % n ))
  fi
  # Walk the pool from the random start and take the first free domain.
  for (( i = 0; i < n; i++ )); do
    cand=$(yq -r ".itest.domains[$(( (idx + i) % n ))]" "$DOMAINS_FILE")
    if [[ -n "$in_use" ]] && grep -qxF "$cand" <<<"$in_use"; then
      continue
    fi
    idx=$(( (idx + i) % n ))
    mkdir -p "$(dirname "$lease_file")"
    echo "$idx" > "$lease_file"
    printf '%s\n' "$cand"
    return 0
  done

  # Fail loudly. Silently double-booking is how a live run gets its DNS
  # taken out from under it.
  echo "domain pool exhausted: all ${n} domains in ${DOMAINS_FILE} are held by another scenario" >&2
  echo "held (domain, pin; pins in other worktrees count too):" >&2
  domain_pins "$own_pin" | sed 's/^/  /' >&2
  echo "tear a scenario down (run.sh --destroy-only <scenario>, from the worktree that holds it) or add a domain to the pool" >&2
  return 1
}

terraform_state_domain() {
  local scenario="$1" sdir domain
  sdir="${REPO_ROOT}/integration-tests/.tf/${scenario}"
  [[ -d "$sdir" ]] || return 1
  domain=$(TF_DATA_DIR="$sdir" terraform -chdir="$(tf_root "$scenario")" \
    output -json integration_targets 2>/dev/null | jq -r '.domain // empty' 2>/dev/null) || return 1
  [[ -n "$domain" && "$domain" != "null" ]] || return 1
  echo "$domain"
}

scenario_overlay_domain() {
  local scenario="$1" file domain
  file="${REPO_ROOT}/integration-tests/.tf/${scenario}/config/cluster.yml"
  [[ -f "$file" ]] || return 1
  domain=$(yq -r '.ingress.domain_name // ""' "$file" 2>/dev/null) || return 1
  [[ -n "$domain" && "$domain" != "null" ]] || return 1
  echo "$domain"
}

lease_domain_for_scenario() {
  local scenario="$1" sdir pin domain state_domain overlay_domain
  sdir="${REPO_ROOT}/integration-tests/.tf/${scenario}"
  pin="${sdir}/.leased-domain"

  if [[ "$KEEP" == "1" ]]; then
    # -s alone would trust a pin holding only a newline, which is what a failed
    # lease used to leave behind; the trimmed name has to be non-empty too.
    if [[ -s "$pin" ]]; then
      domain=$(tr -d '[:space:]' < "$pin")
      if [[ -n "$domain" ]]; then
        echo "$domain"
        return 0
      fi
    fi
    state_domain=$(terraform_state_domain "$scenario" || true)
    overlay_domain=$(scenario_overlay_domain "$scenario" || true)
    if [[ -n "$state_domain" && -n "$overlay_domain" && "$state_domain" != "$overlay_domain" ]]; then
      echo "scenario ${scenario}: kept domain mismatch: terraform output=${state_domain}, generated config=${overlay_domain}" >&2
      echo "scenario ${scenario}: previous --keep apply likely stopped mid-domain rotation; refusing to pick one automatically" >&2
      return 1
    fi
    if [[ -n "$state_domain" ]]; then
      mkdir -p "$sdir"
      printf '%s\n' "$state_domain" > "$pin"
      echo "$state_domain"
      return 0
    fi
    if [[ -n "$overlay_domain" ]]; then
      mkdir -p "$sdir"
      printf '%s\n' "$overlay_domain" > "$pin"
      echo "$overlay_domain"
      return 0
    fi
  fi

  # The `|| return 1` is load-bearing. This function runs inside run_one's
  # $(…), and bash clears errexit in command substitutions, so a failed lease
  # does not stop anything on its own. Without it a missing domains.yml wrote
  # an EMPTY pin, echoed nothing and returned 0, and a domain scenario went on
  # toward Terraform with no test domain (2026-10-16). A blank pool entry is no
  # lease either, so the pin is written only once there is a name to put in it.
  lease_lock_acquire || return 1
  domain=$(lease_domain "$pin") || { lease_lock_release; return 1; }
  if [[ -z "$domain" || "$domain" == "null" ]]; then
    lease_lock_release
    echo "scenario ${scenario}: ${DOMAINS_FILE} handed out a blank entry; refusing to lease it" >&2
    return 1
  fi
  mkdir -p "$sdir"
  printf '%s\n' "$domain" > "$pin"
  lease_lock_release
  echo "$domain"
}

# allow_disruptive_for decides AEROL_ALLOW_DISRUPTIVE for the suite.
#
# Driven by a `disruptive: true` field in the scenario's .caps.yml, NOT by the
# scenario's name. The name match this replaced (`== "cluster-hetero"`) was a
# silent correctness hole: harness.DisruptiveAllowed() turns a 0 into a
# t.Skip, never a failure, so ANY scenario not literally named cluster-hetero
# reported every D-tagged use case as a clean ⚪ skip. A whole matrix could go
# green having exercised none of the failover cases — including UC-117, the
# case the entire secrets-hardening program exists to prove.
#
# cluster-hetero keeps its behaviour because its caps file now says so.
# AEROL_ALLOW_DISRUPTIVE still wins when the operator sets it, and
# --no-disruptive still turns everything off.
allow_disruptive_for() {
  local scenario="$1" caps_file="$2"
  if [[ -n "${AEROL_ALLOW_DISRUPTIVE:-}" ]]; then
    echo "$AEROL_ALLOW_DISRUPTIVE"
    return
  fi
  if [[ "$NO_DISRUPTIVE" == "1" ]]; then
    echo "0"
    return
  fi
  if [[ -f "$caps_file" ]] && [[ "$(yq -r '.disruptive // false' "$caps_file")" == "true" ]]; then
    echo "1"
    return
  fi
  echo "0"
}

# go_tags_for echoes the test-only Go build tags a scenario's local build
# compiles sandboxd with: the caps file's `go_tags`, from the caps file and
# not the scenario name for the reason allow_disruptive_for gives. An
# operator's AEROL_GO_TAGS wins, so one case can be tried on another fleet.
# Empty for every scenario that declares none, which is the release build.
go_tags_for() {
  local caps_file="$1"
  if [[ -n "${AEROL_GO_TAGS:-}" ]]; then
    echo "$AEROL_GO_TAGS"
    return
  fi
  if [[ -f "$caps_file" ]]; then
    yq -r '.go_tags // ""' "$caps_file"
  fi
}

is_stale_wasm_snapshot_ref() {
  local ref="${1:-}"
  # WASM runtime tests use a staged module alias such as "python". A snapshot
  # image ref from the Docker snapshot UCs is not a WASM module and always fails
  # module resolution if it leaks in from the operator's shell environment.
  [[ "$ref" == *"/cluster/"*"/snapshots"* || "$ref" == "cluster/"*"/snapshots"* ]]
}

print_bench_artifact_summary() {
  local bench_out="$1"
  [[ -f "$bench_out" ]] || return 0

  echo "benchmark summary:" >&2
  if ! jq -r '
    if ((.latency // []) | length) > 0 then
      "latency:",
      (.latency[] |
        "  \(.runtime): " +
        "api p50=\(.api_p50_ms)ms p90=\(.api_p90_ms)ms p99=\(.api_p99_ms)ms | " +
        "server p50=\(.server_p50_ms)ms p90=\(.server_p90_ms)ms p99=\(.server_p99_ms)ms | " +
        "running p50=\(.run_p50_ms)ms p90=\(.run_p90_ms)ms p99=\(.run_p99_ms)ms | " +
        "samples=\(.samples) failures=\(.failures)")
    else
      "latency: <missing>"
    end,
    if .density then
      "density: created=\(.density.created) running=\(.density.running) stopped_on_cap=\(.density.stopped_on_cap) safety_cap_hit=\(.density.safety_cap_hit)" +
      (if ((.density.stopped_reason // "") | length) > 0 then " reason=\(.density.stopped_reason)" else "" end)
    else
      "density: <missing>"
    end
  ' "$bench_out" >&2; then
    echo "benchmark summary unavailable: could not parse ${bench_out}" >&2
  fi
}

# write_bench_markdown renders a human-readable companion to the JSON artifact.
# Bench-only runs do not execute the full UC suite, so this is the markdown
# report for make integration-benchmark-* targets (parallel to *-bench.json).
write_bench_markdown() {
  local bench_out="$1"
  [[ -f "$bench_out" ]] || return 0
  local md_out="${bench_out%.json}.md"
  {
    echo "# Benchmark report — $(jq -r '.scenario // "unknown"' "$bench_out")"
    echo
    echo "timestamp: $(jq -r '.timestamp // "unknown"' "$bench_out")"
    echo
    jq -r '
      if .machine then
        "## Machine",
        "",
        ("source: " + (.machine.source // "")),
        ("default_instance: " + (.machine.default_instance // "")),
        "",
        "| node | role | instance_type | extras |",
        "|------|------|---------------|--------|",
        (.machine.nodes[]? |
          "| \(.name) | \(.role) | \(.instance_type // .machine.default_instance // "") | \(.extras // "") |")
      else
        empty
      end
    ' "$bench_out"
    echo
    echo "## UC-94 — create latency"
    echo
    jq -r '
      if ((.latency // []) | length) == 0 then
        "_no latency samples_"
      else
        "| runtime | samples | failures | api p50 | api p90 | api p99 | server p50 | server p90 | server p99 | running p50 | running p90 | running p99 |",
        "|---------|---------|----------|---------|---------|---------|------------|------------|------------|-------------|-------------|-------------|",
        (.latency[] |
          "| \(.runtime) | \(.samples) | \(.failures) | \(.api_p50_ms)ms | \(.api_p90_ms)ms | \(.api_p99_ms)ms | \(.server_p50_ms)ms | \(.server_p90_ms)ms | \(.server_p99_ms)ms | \(.run_p50_ms)ms | \(.run_p90_ms)ms | \(.run_p99_ms)ms |")
      end
    ' "$bench_out"
    echo
    echo "## UC-95 — fleet density"
    echo
    jq -r '
      if .density then
        "- runtime: \(.density.runtime)",
        "- created: \(.density.created)",
        "- running: \(.density.running)",
        "- stopped_on_cap: \(.density.stopped_on_cap)",
        "- safety_cap_hit: \(.density.safety_cap_hit)",
        (if ((.density.stopped_reason // "") | length) > 0 then "- stopped_reason: \(.density.stopped_reason)" else empty end)
      else
        "_no density probe result_"
      end
    ' "$bench_out"
  } > "$md_out"
  echo "bench markdown: ${md_out}" >&2
}

publish_bench_artifacts() {
  local bench_out="$1"
  [[ -n "$bench_out" && -f "$bench_out" ]] || return 0
  echo "bench artifact: ${bench_out}" >&2
  print_bench_artifact_summary "$bench_out"
  write_bench_markdown "$bench_out"
}

tfvar_string_from_files() {
  local name="$1"
  shift
  local file value=""
  for file in "$@"; do
    [[ -f "$file" ]] || continue
    local found
    found=$(sed -nE 's/^[[:space:]]*'"${name}"'[[:space:]]*=[[:space:]]*"([^"]*)".*/\1/p' "$file" | tail -n 1)
    if [[ -n "$found" ]]; then
      value="$found"
    fi
  done
  echo "$value"
}

wait_for_download_url() {
  local url="$1" label="$2" timeout="${3:-900}"
  local deadline=$(( $(date +%s) + timeout ))
  local code="000"

  while (( $(date +%s) < deadline )); do
    code=$(curl -sSL -o /dev/null -w '%{http_code}' \
      --connect-timeout 10 \
      --max-time 30 \
      "$url" 2>/dev/null || true)
    code="${code:-000}"
    if [[ "$code" =~ ^(2|3)[0-9][0-9]$ ]]; then
      echo "bootstrap asset ready: ${label}"
      return 0
    fi
    echo "waiting for bootstrap asset ${label} (${code})" >&2
    sleep 10
  done

  echo "bootstrap asset ${label} not ready after ${timeout}s: ${url} (last HTTP ${code})" >&2
  return 1
}

# verify_leased_zone fails fast when the leased domain's Cloudflare zone does
# not exist in the account the token can see.
#
# WHY: dns.tf resolves the zone through `data.cloudflare_zones` and indexes the
# result with `one(...)`. A zone that is not in the account yields an EMPTY
# list, so the apply dies at dns.tf:48 with "Attempt to get attribute from null
# value" — a message that names neither the domain nor the real cause. That
# costs a full plan cycle and reads like a Terraform bug rather than a stale
# domains.yml. Observed 2026-09-23 when taral.co left the account while
# scenarios/domains.yml still listed sandbox.taral.co first in the pool.
#
# Mirrors dns.tf's own derivation: strip the leftmost label for a subdomain
# ("sandbox.example.com" -> "example.com"), otherwise use the name as-is.
# Best-effort on transport failure — a flaky Cloudflare API must not block a
# provision that would otherwise work; only a definitive "zone absent" aborts.
verify_leased_zone() {
  local domain="$1"
  # An empty name is a failure, not "nothing to check". run_one calls this only
  # for domain scenarios (local-mode never gets here), so an empty argument can
  # only mean a lease that went wrong upstream. This used to return 0, and was
  # one of the gates that let the 2026-10-16 run through with no domain.
  if [[ -z "$domain" ]]; then
    echo "zone precheck: no leased domain to check; refusing to provision a domain scenario without one" >&2
    return 1
  fi

  local token
  token=$(yq -r '.cloudflare.api_token // ""' "${REPO_ROOT}/config/secrets.yml" 2>/dev/null || echo "")
  [[ -n "$token" ]] || return 0

  local zone labels
  IFS='.' read -r -a labels <<<"$domain"
  if (( ${#labels[@]} > 2 )); then
    zone=$(printf '%s.' "${labels[@]:1}"); zone="${zone%.}"
  else
    zone="$domain"
  fi

  local body
  body=$(curl -sS --max-time 20 -H "Authorization: Bearer ${token}" \
    "https://api.cloudflare.com/client/v4/zones?name=${zone}" 2>/dev/null || echo "")
  [[ -n "$body" ]] || { echo "zone precheck: Cloudflare API unreachable, continuing" >&2; return 0; }
  if [[ "$(jq -r '.success // false' <<<"$body" 2>/dev/null)" != "true" ]]; then
    echo "zone precheck: Cloudflare API returned an error, continuing" >&2
    return 0
  fi
  if [[ "$(jq -r '.result | length' <<<"$body" 2>/dev/null)" == "0" ]]; then
    echo "leased domain ${domain} needs Cloudflare zone '${zone}', which this token cannot see." >&2
    echo "  Either the zone left the account or the token lost access to it." >&2
    echo "  Fix: remove ${domain} from integration-tests/scenarios/domains.yml and" >&2
    echo "  delete integration-tests/.tf/<scenario>/.leased-domain to re-lease." >&2
    return 1
  fi
  echo "zone precheck: ${domain} -> zone ${zone} present"
}

# BUILD_SH is the local artifact pipeline (plans/integration-test-security.md §4).
BUILD_SH="${HERE}/lib/build.sh"

# RELEASE_BASE mirrors install.sh's own release URL construction, so a
# --version pin resolves to exactly the assets install.sh would have picked.
# AEROL_RELEASE_BASE replaces it (a fork, or a file:// tree in tests).
RELEASE_BASE="${AEROL_RELEASE_BASE:-https://github.com/aerol-ai/microvm/releases}"
# The download mirror install.sh falls back to (scripts/mirror-sync.sh fills
# it), holding each release at aerolvm/<tag>/<file>. When GitHub's release
# downloads fail (504s for hours on 2026-11-08) a --version pin takes its
# files from here instead. "" or "off" turns it off.
DOWNLOAD_MIRROR="${AEROL_DOWNLOAD_MIRROR-https://aerolvm-downloads.s3.us-east-1.amazonaws.com}"

# release_download_base prints the base URL a pinned release's files come
# from: RELEASE_BASE/download/<tag> when it answers, else the mirror's
# aerolvm/<tag> when that does. checksums.txt is the probe, as every release
# has one. When neither answers it prints the GitHub base anyway, so the run
# fails on the same URL it always did and the message names it.
release_download_base() {
  local tag="$1"
  local primary="${RELEASE_BASE}/download/${tag}"
  if curl -fsIL -o /dev/null --max-time 20 "${primary}/checksums.txt"; then
    printf '%s\n' "$primary"
    return 0
  fi
  local mirror="${DOWNLOAD_MIRROR:-}"
  if [[ -n "$mirror" && "$mirror" != "off" ]]; then
    mirror="${mirror%/}/aerolvm/${tag}"
    if curl -fsIL -o /dev/null --max-time 20 "${mirror}/checksums.txt"; then
      echo "run.sh: ${primary} did not answer; taking ${tag} from the mirror ${mirror}" >&2
      printf '%s\n' "$mirror"
      return 0
    fi
  fi
  echo "run.sh: neither ${primary} nor the mirror has ${tag}'s checksums.txt" >&2
  printf '%s\n' "$primary"
}

# prepare_artifacts decides what binaries this scenario installs and writes the
# answer to <sdir>/artifacts.tfvars, which tf_varfile_args chains last.
#
# WHY the default is a LOCAL build: every scenario before §4 provisioned from
# releases/latest, so a branch could only be tested after it merged and
# released. The security matrix has to run against an unmerged branch, so the
# harness owns the build. --released restores the old behaviour verbatim.
#
# Exports AEROL_BUILD_* for the report's build block, so reports/*.json records
# which tree produced its numbers.
prepare_artifacts() {
  local scenario="$1"
  local out
  out="$(artifacts_tfvars_path "$scenario")"
  mkdir -p "$(dirname "$out")"

  # Every scenario, enterprise ones included, provisions sandboxd built the way
  # a release builds it, with no build tags. Enterprise gets its witness from
  # SB_AUDIT_WITNESS_BACKEND=s3 and the scenario's Object Lock bucket
  # (audit_witness_enabled), not from a test-only build. The one exception is
  # a caps file's go_tags (cluster-chaos: itest_failpoints, for UC-480), and
  # only on the local build below: --released and --version install release
  # binaries, which never carry a tag, and a case that needs one skips there.

  case "$BUILD_MODE" in
    released)
      # No override file at all: Terraform's defaults already point at
      # releases/latest, so this renders byte-identically to the pre-§4 harness.
      rm -f "$out"
      export AEROL_BUILD_MODE="released"
      echo "=== artifacts: releases/latest (--released) ==="
      return 0
      ;;
    version)
      # Pin every asset explicitly rather than passing a version through to
      # install.sh: the pin then shows up in the var-file, the plan, and the
      # report, instead of being invisible inside the node's bootstrap.
      echo "=== artifacts: pinned release ${PIN_VERSION} ==="
      local base
      base="$(release_download_base "$PIN_VERSION")"
      cat >"$out" <<EOF
# generated by run.sh --version ${PIN_VERSION}
sandboxd_url            = "${base}/sandboxd_linux_amd64"
toolboxd_url            = "${base}/toolboxd_linux_amd64"
checksums_url           = "${base}/checksums.txt"
install_script_url      = "${base}/install.sh"
cluster_init_script_url = "${base}/cluster-init.sh"
cluster_join_script_url = "${base}/cluster-join.sh"
EOF
      # Two files a pinned release may not carry come from the working tree's
      # build instead; the product binaries still come from the release.
      #   - cluster-sign-node.sh: every seed downloads it, and releases before
      #     v0.6.7 never shipped it (Terraform's default 404'd).
      #   - audit-receiver: a test fixture, never a release asset. A scenario
      #     with audit_receiver_enabled points webhook export at it, so without
      #     it every export case fails on a pinned release.
      local need_local=()
      if curl -fsIL -o /dev/null --max-time 20 "${base}/cluster-sign-node.sh"; then
        printf 'cluster_sign_node_script_url = "%s"\n' "${base}/cluster-sign-node.sh" >>"$out"
      else
        need_local+=(cluster_sign_node_script_url)
      fi
      # The release's own Caddy. Without it an older install.sh downloads
      # releases/latest/caddy_linux_amd64 and checks it against this
      # release's checksums.txt, which fails as soon as a newer release ships
      # (the adopt gate's v0.6.11 base, the day v0.6.12 came out).
      if curl -fsIL -o /dev/null --max-time 20 "${base}/caddy_linux_amd64"; then
        printf 'caddy_binary_url = "%s"\n' "${base}/caddy_linux_amd64" >>"$out"
      fi
      if grep -Eq '^[[:space:]]*audit_receiver_enabled[[:space:]]*=[[:space:]]*true' "${HERE}/scenarios/${scenario}.tfvars"; then
        need_local+=(audit_receiver_url)
      fi
      if (( ${#need_local[@]} > 0 )); then
        echo "=== artifacts: ${need_local[*]} from the working tree's build (${PIN_VERSION} does not ship it) ==="
        local urls
        # stderr stays visible: if this fails for a reason other than "not
        # published yet", that message is the only clue.
        if ! urls=$("$BUILD_SH" urls --with-receiver); then
          "$BUILD_SH" build --with-receiver >/dev/null
          urls=$("$BUILD_SH" publish --with-receiver)
        fi
        local key
        for key in "${need_local[@]}"; do
          grep -E "^${key}[[:space:]]*=" <<<"$urls" >>"$out" \
            || { echo "run.sh: the working-tree build published no ${key}" >&2; return 1; }
        done
      fi
      export AEROL_BUILD_MODE="version"
      export AEROL_BUILD_VERSION="$PIN_VERSION"
      return 0
      ;;
  esac

  # Default: local build. AEROL_GO_TAGS is passed per call, never exported:
  # `run.sh all` runs scenarios one after another in this shell, and a tag
  # exported for cluster-chaos would build every later scenario's sandboxd
  # with a failpoint in it.
  local go_tags
  go_tags=$(go_tags_for "${HERE}/scenarios/${scenario}.caps.yml")
  if [[ -n "$go_tags" ]]; then
    echo "=== artifacts: sandboxd built with -tags ${go_tags} (test-only; the build id says so) ==="
  fi
  # AEROL_WITH_CADDY=1: the nodes get a Caddy built from this tree
  # (build.sh --with-caddy: install.sh's CADDY_BUILD_VERSION plus every
  # plugin, caddymod/ included) instead of the latest release's Caddy. For a
  # change to the Caddy build or caddymod/.
  local caddy_flag=()
  if [[ "${AEROL_WITH_CADDY:-}" == "1" ]]; then
    caddy_flag=(--with-caddy)
    echo "=== artifacts: Caddy built from this tree (AEROL_WITH_CADDY=1) ==="
  fi
  local build_id
  if [[ "$NO_BUILD" == "1" ]]; then
    build_id=$(AEROL_GO_TAGS="$go_tags" "$BUILD_SH" build-id)
    echo "=== artifacts: reusing published build ${build_id} (--no-build) ==="
    # Fall back to building rather than aborting when the build is not
    # published.
    #
    # The build id is derived from the COMMIT, so ANY commit between
    # publishing and launching invalidates it — including a docs-only one.
    # That put "reuse the published build" and "I just committed" in
    # permanent conflict, and cost three launches in one session, each
    # failing several minutes in with:
    #
    #   build.sh: s3://.../builds/<id>/sandboxd_linux_amd64 is missing
    #
    # --no-build means "don't rebuild if you don't have to", not "abort if
    # anything changed". Say clearly that it is building, so the fallback is
    # never mistaken for a cache hit.
    # stderr is NOT suppressed: if the failure is something other than a
    # missing build (bad credentials, an unreachable bucket) that message is
    # the only clue, and the fallback build would fail for the same reason.
    if ! AEROL_GO_TAGS="$go_tags" "$BUILD_SH" urls --with-receiver ${caddy_flag[@]+"${caddy_flag[@]}"} >"$out"; then
      echo "=== --no-build: ${build_id} is not published; building and publishing it now ===" >&2
      build_id=$(AEROL_GO_TAGS="$go_tags" "$BUILD_SH" build --with-receiver ${caddy_flag[@]+"${caddy_flag[@]}"})
      AEROL_GO_TAGS="$go_tags" "$BUILD_SH" publish --with-receiver ${caddy_flag[@]+"${caddy_flag[@]}"} >"$out"
    fi
  else
    echo "=== artifacts: building locally ==="
    # --with-receiver on every build: the fixture is CGO-free and adds ~2s, and
    # the alternative is a scenario that enables the receiver discovering at
    # apply time that this build did not produce one. Skipped automatically on
    # refs that predate it.
    build_id=$(AEROL_GO_TAGS="$go_tags" "$BUILD_SH" build --with-receiver ${caddy_flag[@]+"${caddy_flag[@]}"})
    AEROL_GO_TAGS="$go_tags" "$BUILD_SH" publish --with-receiver ${caddy_flag[@]+"${caddy_flag[@]}"} >"$out"
  fi

  export AEROL_BUILD_MODE="local"
  export AEROL_BUILD_ID="$build_id"
  # buildinfo.json is the build's own record; reading it here keeps run.sh from
  # re-deriving the sha and the dirty flag and getting a different answer.
  local info="${REPO_ROOT}/integration-tests/.build/${build_id}/buildinfo.json"
  if [[ -f "$info" ]]; then
    AEROL_BUILD_GIT_SHA=$(jq -r '.git_sha // ""' "$info")
    AEROL_BUILD_DIRTY=$(jq -r '.dirty // false' "$info")
    export AEROL_BUILD_GIT_SHA AEROL_BUILD_DIRTY
  fi
  echo "=== artifacts: build ${build_id} published ==="
  if [[ "${AEROL_BUILD_DIRTY:-false}" == "true" ]]; then
    echo "NOTE: building from a DIRTY tree — this run is not reproducible from git." >&2
  fi
}

# probe_artifact_url checks that an anonymous HTTP client can actually fetch a
# presigned URL.
#
# It uses a one-byte RANGED GET, not HEAD. A SigV4 presigned URL signs the HTTP
# METHOD, so a HEAD against a GET-presigned URL fails with SignatureDoesNotMatch
# — the plan's §4.4 wording says "HEAD the three presigned URLs", which would
# reject every healthy build. A ranged GET is the same signed method, costs one


# byte, and still proves reachability + signature validity.
#
# Only "no response at all" (000) is retried. A 403/404 is S3 answering that
# the object or signature is wrong, and retrying would just delay the same
# verdict; a 000 is the operator's own link dropping a request, which aborted
# a whole T18 launch once before anything was provisioned.
probe_artifact_url() {
  local url="$1" label="$2"
  local code attempt
  for attempt in 1 2 3; do
    # curl prints 000 itself on a transport failure; `|| true` keeps set -e
    # from firing without appending a second "000" to the captured code.
    code=$(curl -sS -o /dev/null -w '%{http_code}' \
      --range 0-0 --connect-timeout 10 --max-time 30 "$url" 2>/dev/null || true)
    code="${code:-000}"
    if [[ "$code" =~ ^(200|206|30[0-9])$ ]]; then
      echo "artifact ready: ${label}"
      return 0
    fi
    [[ "$code" == "000" && "$attempt" -lt 3 ]] || break
    echo "artifact ${label}: no response (attempt ${attempt}/3), retrying" >&2
    sleep 5
  done
  echo "artifact ${label} not fetchable (HTTP ${code}): ${url}" >&2
  return 1
}

wait_for_bootstrap_assets() {
  local tfvars_file="$1"
  local artifacts_file="${2:-}"
  local timeout="${AEROL_BOOTSTRAP_ASSET_WAIT_TIMEOUT:-900}"
  local default_base="${RELEASE_BASE}/latest/download"

  # Local-build mode: the assets are objects WE just uploaded, so there is
  # nothing to wait for — a release-publishing race cannot exist. Polling
  # GitHub here would be worse than useless: it would pass against
  # releases/latest while the node installs something else entirely. Probe the
  # presigned URLs we are actually going to hand the node instead, which also
  # catches an expired or malformed presign before 3 instances boot against it.
  if [[ -n "$artifacts_file" && -f "$artifacts_file" ]]; then
    echo "=== checking local artifact URLs ==="
    local name
    for name in sandboxd_url toolboxd_url checksums_url \
      install_script_url cluster_init_script_url cluster_join_script_url \
      cluster_sign_node_script_url; do
      local url
      url=$(tfvar_string_from_files "$name" "$artifacts_file")
      if [[ -z "$url" ]]; then
        # cluster-sign-node.sh only exists on refs that carry the CSR
        # rendezvous; a build of an older ref legitimately omits it.
        if [[ "$name" == "cluster_sign_node_script_url" ]]; then
          echo "artifacts: no ${name} in this build (older ref) — seed will use the released signer" >&2
          continue
        fi
        echo "artifacts file has no ${name}: ${artifacts_file}" >&2
        return 1
      fi
      probe_artifact_url "$url" "$name"
    done
    return 0
  fi

  local install_url cluster_init_url cluster_join_url
  install_url=$(tfvar_string_from_files install_script_url "$PROD_TFVARS" "$tfvars_file")
  cluster_init_url=$(tfvar_string_from_files cluster_init_script_url "$PROD_TFVARS" "$tfvars_file")
  cluster_join_url=$(tfvar_string_from_files cluster_join_script_url "$PROD_TFVARS" "$tfvars_file")

  install_url="${install_url:-${default_base}/install.sh}"
  cluster_init_url="${cluster_init_url:-${default_base}/cluster-init.sh}"
  cluster_join_url="${cluster_join_url:-${default_base}/cluster-join.sh}"

  echo "=== checking bootstrap assets ==="
  wait_for_download_url "$install_url" "install.sh" "$timeout"
  wait_for_download_url "$cluster_init_url" "cluster-init.sh" "$timeout"
  wait_for_download_url "$cluster_join_url" "cluster-join.sh" "$timeout"
}

run_one() {
  local scenario="$1"
  local sdir="${REPO_ROOT}/integration-tests/.tf/${scenario}"
  local overlay="${sdir}/config"

  acknowledge_hetero_obs_t7 "$scenario"

  # Preflight: a scenario is fully described by its tfvars + caps.yml. Fail
  # cleanly here rather than mid-terraform when one is missing (e.g. `all`
  # running before a scenario's files exist).
  local tfvars_file="${HERE}/scenarios/${scenario}.tfvars"
  local caps_file="${HERE}/scenarios/${scenario}.caps.yml"
  if [[ ! -f "$tfvars_file" || ! -f "$caps_file" ]]; then
    echo "scenario ${scenario}: missing $(basename "$tfvars_file") or $(basename "$caps_file")" >&2
    return 2
  fi

  # Claim the scenario name before the domain lease, so a refused run leaves
  # no pin behind. A claim this run made is dropped again if it exits before
  # the teardown trap below takes over: nothing has been applied yet. A claim
  # that was already here belongs to a kept stack and stays.
  local had_claim=0
  [[ -f "${sdir}/.state-claim" ]] && had_claim=1
  claim_scenario "$scenario" || return 1
  if [[ "$had_claim" == "0" ]]; then
    trap "release_scenario_claim '${scenario}'" EXIT INT TERM
  fi

  mkdir -p "$overlay"

  local prod_domain leased cluster_name state_key
  prod_domain=$(yq -r '.ingress.domain_name' "$CONFIG_CLUSTER")
  cluster_name="aerolvm-itest-${scenario}"
  state_key="integration/${scenario}/terraform.tfstate"

  # Capability checks read the structured list (not a substring grep, which
  # would false-match the word "domain" in a caps-file comment).
  local caps_domain caps_wasm caps_cluster caps_platform_volumes caps_docker_pool caps_docker_netns_pool caps_docker_engine caps_containerd_pool
  caps_domain=$(yq -r '.capabilities | contains(["domain"])' "$caps_file")
  caps_wasm=$(yq -r '.capabilities | contains(["wasm"])' "$caps_file")
  caps_cluster=$(yq -r '.capabilities | contains(["cluster"])' "$caps_file")
  caps_platform_volumes=$(yq -r '.capabilities | contains(["platform-volumes"])' "$caps_file")
  caps_docker_pool=$(yq -r '.capabilities | contains(["docker-pool"])' "$caps_file")
  caps_docker_netns_pool=$(yq -r '.capabilities | contains(["docker-netns-pool"])' "$caps_file")
  caps_docker_engine=$(yq -r '.capabilities | contains(["docker-engine"])' "$caps_file")
  caps_containerd_pool=$(yq -r '.capabilities | contains(["containerd-pool"])' "$caps_file")
  caps_obs=$(yq -r '.capabilities | contains(["observability"])' "$caps_file")
  # Identity and access (plans/identity-and-access.md T12). pat-scope-host:
  # the nodes run SB_PAT_SCOPE=host, so the PAT works only from a loopback
  # peer and every remote call needs a named token (see mint_suite_token).
  # audit-export-s3: the suite reads the scenario's audit export bucket.
  local caps_pat_scope_host caps_audit_export_s3
  caps_pat_scope_host=$(yq -r '.capabilities | contains(["pat-scope-host"])' "$caps_file")
  caps_audit_export_s3=$(yq -r '.capabilities | contains(["audit-export-s3"])' "$caps_file")
  if [[ "$caps_domain" == "true" ]]; then
    # Refused by hand, not left to errexit. The lease runs inside $(…), where
    # bash clears -e, and errexit in run_one itself is off whenever a caller
    # wraps it in `if` or `||`. An empty name used to flow on as the local-mode
    # placeholder at the safety gate, a skipped zone precheck and an empty
    # ingress.domain_name in the overlay: that is how a domain scenario reached
    # the edge of a Terraform apply on 2026-10-16 with no test domain at all.
    leased=$(lease_domain_for_scenario "$scenario") || leased=""
    if [[ -z "$leased" ]]; then
      echo "scenario ${scenario}: needs a test domain but none was leased; refusing to provision." >&2
      echo "  The pool is ${DOMAINS_FILE}" >&2
      echo "  It is gitignored, so a fresh clone or worktree has none: copy" >&2
      echo "  scenarios/domains.example.yml there and list test FQDNs you control." >&2
      echo "  Any other reason the lease failed is printed above." >&2
      return 1
    fi
  else
    leased="" # local-mode: no domain
  fi

  # Point this scenario's Caddy at the persistent cross-run cert store (if the
  # operator ran `make integration-cert-store-init`) so a leased-domain wildcard
  # cert is reused instead of re-issued. Written before apply so tf_varfile_args
  # picks it up for both the apply and the teardown/destroy that share it.
  emit_cert_storage_tfvars "$scenario" "$sdir" "$caps_domain"

  # SAFETY GATE — before any apply. A domain scenario is checked against the
  # name it is about to point DNS at. The .invalid placeholder is only for a
  # scenario with no domain at all (local-mode): the collision tripwire still
  # needs a name, and a reserved TLD can never collide with prod. Picking it by
  # capability, not by `${leased:-…}`, keeps an empty lease from passing the
  # gate under the placeholder's name.
  local safety_domain="none.itest.invalid"
  if [[ "$caps_domain" == "true" ]]; then
    safety_domain="$leased"
  fi
  bash "$PROVISION" check-safety "$state_key" "$safety_domain" "$prod_domain" "$cluster_name"
  if [[ "$caps_domain" == "true" ]]; then
    verify_leased_zone "$leased"
  fi

  # Who may reach SSH and the API: this runner, unless the operator's tfvars
  # say. After the gate, which runs before anything leaves this machine.
  emit_admin_cidrs_tfvars "$sdir"

  # The nodes' cost guard, in the var-files the apply and the destroy share.
  emit_node_guard_tfvars "${HERE}/scenarios/${scenario}.tfvars" "$sdir"

  # Resolve the SSH identity BEFORE anything is provisioned. wait_for_cloud_init
  # is an SSH call, and without a key it burns its whole timeout, the harness
  # never learns that user-data is still running, and the daemon gets only the
  # health budget to finish booting — which surfaces as "infra not ready" with
  # an empty diagnostics artifact, because collecting that is SSH too.
  resolve_ssh_identity "${HERE}/scenarios/${scenario}.tfvars" "$PROD_TFVARS"

  # Decide + publish this scenario's artifacts before the asset check, so the
  # check probes the URLs the nodes will really use. Runs after the safety gate
  # because nothing should touch AWS until the tripwires have passed.
  prepare_artifacts "$scenario"
  wait_for_bootstrap_assets "$tfvars_file" "$(artifacts_tfvars_path "$scenario")"

  # Config overlay: start from prod config, neutralize prod-only side effects,
  # set the leased domain. Secrets are symlinked (never copied).
  local acme_issuer="https://acme-staging-v02.api.letsencrypt.org/directory"
  [[ "$PROD_TLS" == "1" ]] && acme_issuer="" # empty -> Caddy default (prod LE)
  # wasm.enabled follows the scenario's wasm capability so the wasm worker can
  # actually run modules (the wasm-runtime UCs still gate on a staged module
  # ref via AEROL_WASM_MODULE_REF; this just turns the runtime on).
  # When wasm runs we also turn on a shallow warm-worker pool so creates can
  # skip cold module compile without overloading small cluster nodes. The depth
  # is per module digest; raising it to the benchmark sample count multiplies
  # across every staged language runtime and can prevent the cluster from
  # reaching readiness. Operators can still override with AEROL_WASM_POOL_DEPTH.
  local wasm_pool_enabled="false" wasm_pool_depth=0
  if [[ "$caps_wasm" == "true" ]]; then
    local wasm_pool_default_depth=2
    wasm_pool_enabled="true"
    wasm_pool_depth="${AEROL_WASM_POOL_DEPTH:-$wasm_pool_default_depth}"
  fi
  # Docker warm pool follows the explicit docker-pool capability, NOT the
  # docker runtime capability: each parked slot holds a default-shaped
  # capacity reservation, which lowers the UC-95 density ceiling — scenarios
  # opt in deliberately (the docker benchmark does; see
  # plans/docker-warm-pool.md §9 for the adjusted density gate).
  local docker_pool_depth
  docker_pool_depth="${AEROL_DOCKER_POOL_DEPTH:-2}"
  # Pause-netns pool follows its own docker-netns-pool capability: unlike the
  # per-image warm pool it holds no capacity reservations (a pause slot is
  # ~1MB + one bridge IP), but it is still opt-in per scenario so the
  # benchmark rows can compare prepaid-netns creates against plain cold path
  # scenarios. Depth override mirrors the other pools.
  local docker_netns_pool_depth
  docker_netns_pool_depth="${AEROL_DOCKER_NETNS_POOL_DEPTH:-4}"
  # containerd warm pool follows its own containerd-pool capability, for the
  # same reason as docker-pool: each waiting container holds a default-shaped
  # capacity reservation and a netns slot, which moves the UC-95 density
  # ceiling, so a scenario opts in on purpose. It is written false otherwise so
  # a pool an operator turned on in config/cluster.yml never leaks into a run.
  # It only acts on the containerd engine; a docker-engine scenario ignores it.
  local containerd_pool_depth
  containerd_pool_depth="${AEROL_CONTAINERD_POOL_DEPTH:-2}"
  # Container engine policy: containerd is the DEFAULT engine for every
  # deployment mode. Only a scenario advertising the `docker-engine` capability
  # opts back out to dockerd — the local dev install (local-mode) and the docker
  # A/B benchmark baseline (cluster-3-mixed-docker), which must stay docker to
  # remain a valid comparison against cluster-3-mixed-containerd. This encodes
  # the target end-state of the docker->containerd migration: "local install
  # uses docker, every real deployment uses containerd." Terraform bootstrap
  # writes SB_CONTAINER_ENGINE=${container_engine} and, when containerd, also
  # installs the CNI plugins + buildkitd the native driver needs.
  #
  # NOTE: the containerd-engine capability no longer drives this choice — it
  # gates the containerd-specific soak/coexistence UCs (UC-99..102) and the
  # distinctly-labeled benchmark row (see harness CapContainerdEngine).
  local container_engine="containerd"
  if [[ "$caps_docker_engine" == "true" ]]; then
    container_engine="docker"
  fi
  # Upstream auto-import (pulling private prod images through AOCR hooks) and
  # the fleet control plane are prod-only side effects we always neutralize.
  # privilege_mode single, whatever config/cluster.yml says: these builds
  # carry an aerolvm-rootd no release key signed, which split refuses at
  # bootstrap (safety/run_privilege_mode_test.go). A warm pool that is on
  # waits with the suite's own image (AEROL_TEST_IMAGE, from ECR Public):
  # with no images named, sandboxd waits with alpine:3.20 from Docker Hub,
  # which limits anonymous pulls, and the suite's creates would miss the
  # pool (#1793). A pool that is off is left as it is, so the nodes' user
  # data does not change.
  yq '.auto_import.enabled = false
      | .fleet_control_plane.enabled = false
      | .privilege_mode = "single"
      | .wasm.enabled = '"$caps_wasm"'
      | .wasm.pool.enabled = '"$wasm_pool_enabled"'
      | .wasm.pool.depth_default = '"$wasm_pool_depth"'
      | .docker.pool.enabled = '"$caps_docker_pool"'
      | .docker.pool.depth = '"$docker_pool_depth"'
      | with(select('"$caps_docker_pool"'); .docker.pool.images = ["'"$AEROL_TEST_IMAGE"'"])
      | .docker.netns_pool.enabled = '"$caps_docker_netns_pool"'
      | .docker.netns_pool.depth = '"$docker_netns_pool_depth"'
      | .containerd.pool.enabled = '"$caps_containerd_pool"'
      | .containerd.pool.depth = '"$containerd_pool_depth"'
      | with(select('"$caps_containerd_pool"'); .containerd.pool.images = ["'"$AEROL_TEST_IMAGE"'"])
      | .container_engine = "'"$container_engine"'"
      | .platform_volumes.enabled = '"$caps_platform_volumes"'
      | .platform_volumes.backend = "s3"
      | .platform_volumes.s3_bucket = ""
      | .platform_volumes.s3_prefix = "integration-platform-volumes/'"$scenario"'"
      | .platform_volumes.s3_region = ""
      | .platform_volumes.s3_endpoint = ""
      | .platform_volumes.s3_access_key_id = ""
      | .platform_volumes.s3_secret_access_key = ""
      | (.ingress.acme_ca // "") = "'"$acme_issuer"'"
      | (.ingress.domain_name) = "'"${leased}"'"' \
    "$CONFIG_CLUSTER" > "${overlay}/cluster.yml"

  # AOCR mirror + snapshot distribution. Single-node/local-mode don't need
  # cross-node image sharing, so the mirror is fully neutralized there. Cluster
  # scenarios KEEP the mirror and turn snapshot push ON so a sandbox created
  # from a peer node's snapshot can pull it (UC-21) — mirroring prod.
  #
  # We deliberately do NOT override auto_import.cluster_id: the AOCR cluster PAT
  # (symlinked from config/secrets.yml, reused as the push credential) is bound
  # server-side to one cluster_id, and AOCR only authorizes pushes to that PAT's
  # own `cluster/<id>/...` namespace (auth/src/clusterPat.ts evaluateClusterPatScope).
  # A scenario-specific id would land outside the PAT's namespace and 403, so the
  # config's cluster_id (which the PAT is registered for) must be used as-is.
  #
  # Cleanup: snapshots push to `cluster/<id>/snapshots/<name>:latest<suffix>`.
  # We append an AOCR TTL suffix so the registry reaper auto-deletes each test
  # snapshot 1h after push (AOCR parses `--ttl-<dur>` off the tag end). Without
  # it, every uniquely-named test snapshot becomes its own repo that the
  # keep-latest rule never expires, leaking repos into the shared namespace.
  if [[ "$caps_cluster" == "true" ]]; then
    yq -i '.mirror.push_host = "aocr.aerol.ai"
        | .mirror.snapshot_push_enabled = true
        | .mirror.snapshot_push_tag_suffix = "--ttl-1h"' \
      "${overlay}/cluster.yml"
  else
    yq -i '.mirror.host = ""
        | .mirror.push_host = ""
        | .mirror.snapshot_push_enabled = false' \
      "${overlay}/cluster.yml"
  fi

  # When the scenario advertises wasm, stage the curated language runtimes by
  # splicing fixtures/wasm/modules.yml (url + sha256 per module) into
  # wasm.standard_modules. Nodes fetch + verify them at boot under their alias
  # (python/ruby/php), so the wasm-runtime UC has something real to run.
  if [[ "$caps_wasm" == "true" ]]; then
    yq -i '.wasm.standard_modules = load("'"${HERE}/fixtures/wasm/modules.yml"'").standard_modules' \
      "${overlay}/cluster.yml"
  fi
  ln -sf "${REPO_ROOT}/config/secrets.yml" "${overlay}/secrets.yml"

  if uses_module_url "$scenario"; then
    prepare_module_root "$scenario"
  fi

  trap "teardown '${scenario}'" EXIT INT TERM

  echo "=== provisioning ${scenario} (domain=${leased:-none}) ==="
  TF_DATA_DIR="$sdir" tf_init_failover -chdir="$(tf_root "$scenario")" init -reconfigure -input=false \
    -backend-config="key=${state_key}"
  # shellcheck disable=SC2046
  TF_DATA_DIR="$sdir" terraform -chdir="$(tf_root "$scenario")" apply -auto-approve -input=false \
    $(tf_varfile_args "$scenario") \
    $(download_mirror_tfvar_args) \
    -var="config_dir=${overlay}" \
    -var="force_on_demand=$(on_demand_tfvar)" \
    -var="deploy_obs=$(deploy_obs_tfvar "$caps_file")" \
    -var="api_load_balancer=$(api_lb_tfvar "$caps_file")"

  # Discover endpoint.
  local targets base_url pat grafana_url pushgateway_url
  targets=$(TF_DATA_DIR="$sdir" terraform -chdir="$(tf_root "$scenario")" output -json integration_targets)
  grafana_url=$(echo "$targets" | jq -r '.grafana_url // ""')
  pushgateway_url=$(echo "$targets" | jq -r '.pushgateway_url // ""')
  pat=$(yq -r '.cluster.pat_token' "${REPO_ROOT}/config/secrets.yml")
  # api_token is what every REMOTE call presents: the PAT, unless the
  # scenario confines the PAT to the host, in which case it is an admin avm_
  # token minted on the seed's loopback below. Calls made on a node over SSH
  # (log collection, membership dumps) keep the PAT, which works there.
  local api_token="$pat"

  local inconclusive=0
  if [[ "$caps_domain" == "true" ]]; then
    base_url=$(echo "$targets" | jq -r '.base_url')
    wait_for_dns "$leased" || inconclusive=1
    # TLS is a PRE-WAIT, not a verdict. wait_for_health below talks to the same
    # https:// base URL, so a healthy API proves the handshake works — whereas
    # treating a TLS timeout as fatal marks a perfectly good box inconclusive
    # and throws away the whole suite run.
    #
    # That is not hypothetical: an instance REPLACEMENT (new box must obtain and
    # load the cert while the old A record is still cached) blew the 300s budget
    # on 2026-09-23, and the box was serving a valid Let's Encrypt cert minutes
    # later. Replacement is the COMMON case now, because the local-build
    # pipeline changes user_data on every code change.
    wait_for_tls "$leased" || echo "tls: pre-wait timed out; deferring to the health probe" >&2
    if [[ "$caps_pat_scope_host" == "true" ]]; then
      # Mint before the first health probe: through Caddy the PAT is a 401.
      api_token=$(mint_suite_token "ubuntu@$(echo "$targets" | jq -r '.seed_ip')" "$pat" "$scenario") || {
        api_token="$pat"
        inconclusive=1
      }
    fi
    wait_for_health "$base_url" "$api_token" || inconclusive=1
    # A healthy API is not a finished box. A scenario's extra_user_data runs
    # after install and may restart sandboxd and the egress gateway: the
    # private-cloud one installs dnsmasq and squid and writes the operator
    # file, and a suite started on the first healthy probe ran every
    # private-cloud use case before the file was in effect. So wait for
    # cloud-init too, then probe again. A user-data error is reported, not
    # fatal: the run goes ahead as it did before this wait existed.
    if [[ "$inconclusive" != "1" && -n "${AEROL_SSH_IDENTITY_FILE:-}" ]]; then
      local seed_ip ci_rc=0
      seed_ip=$(echo "$targets" | jq -r '.seed_ip')
      wait_for_cloud_init "ubuntu@${seed_ip}" || ci_rc=$?
      if (( ci_rc != 0 )); then
        echo "cloud-init: not confirmed done on ${seed_ip} (rc=${ci_rc}); running the suite anyway" >&2
      fi
      wait_for_health "$base_url" "$api_token" || inconclusive=1
    fi
  else
    # local-mode: SSH tunnel to the seed, talk to localhost:21212. Unlike the
    # domain branch there's no DNS/TLS wait to absorb boot time, so wait for
    # cloud-init to finish before opening the tunnel — otherwise the lone health
    # budget would race a still-installing box and false-flag inconclusive.
    local seed_ip
    seed_ip=$(echo "$targets" | jq -r '.seed_ip')
    if wait_for_cloud_init "ubuntu@${seed_ip}"; then
      # Reap any tunnel a previous (crashed) run leaked on this port — it would
      # otherwise win the bind and point the health probe at a destroyed box.
      kill_matching "ssh.* -L ${LOCAL_API_PORT}:localhost:21212 " || true
      # Foreground-backgrounded (not -f) so we keep the PID for teardown.
      # ExitOnForwardFailure makes ssh exit immediately if the local bind
      # fails, instead of staying up forwarding nothing for 300s of health.
      ssh -N -o ExitOnForwardFailure=yes "${SSH_OPTS[@]}" \
        -L "${LOCAL_API_PORT}:localhost:21212" "ubuntu@${seed_ip}" &
      SSH_TUNNEL_PID=$!
      base_url="http://localhost:${LOCAL_API_PORT}"
      # Give ssh a beat to bind (or die on a bad forward) before probing, so a
      # bind failure surfaces as a clear message rather than a health timeout.
      sleep 2
      if ! kill -0 "$SSH_TUNNEL_PID" 2>/dev/null; then
        echo "local-mode: SSH port-forward failed to start (is :${LOCAL_API_PORT} already in use?)" >&2
        SSH_TUNNEL_PID=""
        inconclusive=1
      else
        wait_for_health "$base_url" "$pat" || inconclusive=1
      fi
    else
      inconclusive=1
    fi
  fi

  # Stage the curated wasm standard modules before the suite runs. Terraform
  # only renders the SB_WASM_STANDARD_MODULES alias contract; the bytes are
  # normally staged by Ansible (which the harness never runs), and sandboxd does
  # not fetch them at boot. Without this every wasm create fails placement with
  # ErrNoPlacementTarget. Restarts sandboxd, so re-probe health afterwards.
  if [[ "$inconclusive" != "1" && "$caps_wasm" == "true" ]]; then
    echo "=== staging wasm standard modules on ${scenario} ==="
    if stage_wasm_modules "${HERE}/fixtures/wasm" "${overlay}/cluster.yml" "$caps_domain" "$targets"; then
      wait_for_health "$base_url" "$api_token" || inconclusive=1
    else
      echo "scenario ${scenario}: wasm module staging failed" >&2
      inconclusive=1
    fi
  fi

  # Expected cluster size, if the scenario's caps.yml declares one. Drives
  # AEROL_EXPECTED_MEMBERS so the cluster UCs assert an exact node count.
  local expected_members
  expected_members=$(yq -r '.expected_members // ""' "$caps_file")
  if [[ "$inconclusive" != "1" && "$caps_cluster" == "true" && -n "$expected_members" ]]; then
    wait_for_members "$base_url" "$api_token" "$expected_members" || inconclusive=1
  fi

  # Observability stack: wait for Grafana after sandboxd health (obs user_data
  # installs docker + compose and can lag the node bootstrap).
  if [[ "$inconclusive" != "1" && "$caps_obs" == "true" && -n "$grafana_url" ]]; then
    echo "=== waiting for observability stack (${grafana_url}) ==="
    if wait_for_grafana "$grafana_url"; then
      export AEROL_OBS_GRAFANA_URL="$grafana_url"
      export AEROL_OBS_PUSHGATEWAY_URL="$pushgateway_url"
      # catalogue.PushgatewayURL reads AEROL_PUSHGATEWAY_URL (suite/sims).
      export AEROL_PUSHGATEWAY_URL="${AEROL_PUSHGATEWAY_URL:-$pushgateway_url}"
      export AEROL_SOAK_HOURS="${AEROL_SOAK_HOURS:-${AEROL_OBS_SOAK_HOURS:-}}"
    else
      echo "scenario ${scenario}: grafana not ready" >&2
      inconclusive=1
    fi
  fi

  # For wasm-capable scenarios the runtime UC references a staged standard
  # module by alias; default to python (override by exporting the env var).
  local wasm_ref=""
  [[ "$caps_wasm" == "true" ]] && wasm_ref="${AEROL_WASM_MODULE_REF:-python}"
  if [[ "$caps_wasm" == "true" ]] && is_stale_wasm_snapshot_ref "$wasm_ref"; then
    echo "scenario ${scenario}: ignoring stale snapshot image ref in AEROL_WASM_MODULE_REF=${wasm_ref}; using staged wasm module alias 'python'" >&2
    wasm_ref="python"
  fi

  mkdir -p "${HERE}/reports"
  # A successful run does not collect a failure-log artifact, so clear any
  # stale copy from an earlier failed attempt before this scenario starts.
  # Otherwise a green report can sit next to old red diagnostics and send the
  # operator chasing a fixed issue.
  rm -f "${HERE}/reports/${scenario}-failure-logs.txt"
  local json_out="${sdir}/test.json"
  if [[ "$inconclusive" == "1" ]]; then
    echo "scenario ${scenario}: infra not ready (spot reclaim / propagation) — marking inconclusive" >&2
    # Capture daemon logs before teardown nukes the box. local-mode runs no
    # Caddy (API bound on 127.0.0.1), so only sandboxd exists; domain scenarios
    # (single-node + cluster) front the API with Caddy, so grab both per node.
    collect_failure_logs "$scenario" "$caps_domain" "$targets" "$pat"
    : > "$json_out"
    AEROL_SCENARIO="$scenario" go run "${HERE}/report" -scenario "$scenario" -inconclusive \
      -json "$json_out" -out "${HERE}/reports"
    return 0
  fi

  # --bench-only: provision (above) then run UC-94/UC-95 only — no full suite,
  # no Docker sandbox creates unless AEROL_BENCH_RUNTIMES includes docker.
  if [[ "$BENCH_ONLY" == "1" ]]; then
    local bench_out="${AEROL_BENCH_OUT:-integration-tests/reports/${scenario}-bench.json}"
    set +e
    run_bench_tests "$scenario" "$base_url" "$api_token" "$caps_file" "$leased" \
      "$expected_members" "$wasm_ref" "$bench_out"
    local test_rc=$?
    set -e
    if [[ "$test_rc" != "0" ]]; then
      collect_failure_logs "$scenario" "$caps_domain" "$targets" "$pat"
      return "$test_rc"
    fi
    return 0
  fi

  echo "=== running suite against ${base_url} ==="
  local allow_disruptive
  allow_disruptive=$(allow_disruptive_for "$scenario" "$caps_file")
  if [[ "$allow_disruptive" == "1" ]]; then
    echo "disruptive fault-injection tests enabled for ${scenario} (caps: disruptive: true)" >&2
  fi
  # go test runs with cwd = the package dir (integration-tests/suite), so bench
  # artifact paths from the Makefile must be absolute or WriteFile lands under
  # suite/integration-tests/reports/... and fails with ENOENT.
  local bench_out="${AEROL_BENCH_OUT:-}"
  if [[ -n "$bench_out" && "$bench_out" != /* ]]; then
    bench_out="${REPO_ROOT}/${bench_out}"
  fi
  if [[ "${AEROL_BENCH:-}" == "1" ]]; then
    echo "benchmark enabled (UC-94/UC-95); artifact=${bench_out:-logs only}" >&2
    if [[ -n "$bench_out" ]]; then
      mkdir -p "$(dirname "$bench_out")"
      rm -f "$bench_out"
    fi
  fi
  set +e
  local catalogue_out="${AEROL_CATALOGUE_OUT:-${HERE}/reports/${scenario}-catalogue.json}"
  if [[ "$catalogue_out" != /* ]]; then
    catalogue_out="${REPO_ROOT}/${catalogue_out}"
  fi
  mkdir -p "$(dirname "$catalogue_out")"

  # Perf-1 clean window: when density (UC-95) and the resident sims run in the
  # same pass, serialize test packages (-p 1) so long-lived postgres/redis/jupyter
  # sims aren't occupying the node while UC-95 measures the density ceiling.
  # Only for the bench+sims combo — normal integration runs keep full parallelism.
  local pflag=""
  if [[ "${AEROL_BENCH:-}" == "1" && "${AEROL_SIMS:-}" == "1" ]]; then
    pflag="-p 1"
  fi

  # AEROL_TEST_RUN narrows the pass to a subset of tests (a Go -run regex).
  # It exists for iterating against a kept cluster: re-running only the
  # security cases against an already-provisioned fleet is minutes instead of
  # a re-provision. The report it writes covers only the tests that ran, so
  # a narrowed pass must never be published as a full matrix.
  # An array, not a string: the regex is passed as ONE argv element. An
  # unquoted string expansion would word-split it (and glob a `*` in it),
  # while a quoted one would hand `-run <regex>` to go test as a single
  # argument. Both fail in ways that look like "the filter matched nothing".
  #
  # Expanded as ${runflag[@]+"${runflag[@]}"} at the call site: this script is
  # `set -u` and /bin/bash on macOS is 3.2, where a bare "${arr[@]}" on an
  # EMPTY array is an unbound-variable error — so the common case (no filter)
  # would abort the run.
  local -a runflag=()
  # A FOCUSED scenario (a `focus:` block in its caps file, e.g. cluster-chaos)
  # runs only the tests that claim its focus capability's use cases, on
  # purpose and every time. Unlike AEROL_TEST_RUN that run IS the scenario's
  # canonical report, so it keeps the scenario's name; gen is told the focus
  # capability and marks every other use case "skip (not in this focused
  # scenario)" instead of "missing". An operator's AEROL_TEST_RUN still wins
  # and still reports as -partial.
  local focus_run focus_cap
  focus_run=$(yq -r '.focus.run // ""' "$caps_file")
  focus_cap=$(yq -r '.focus.capability // ""' "$caps_file")
  local -a focusflag=()
  if [[ -n "${AEROL_TEST_RUN:-}" ]]; then
    runflag=(-run "${AEROL_TEST_RUN}")
    echo "test filter: -run ${AEROL_TEST_RUN} (PARTIAL pass; the report covers only these tests)" >&2
  elif [[ -n "$focus_run" && -n "$focus_cap" ]]; then
    runflag=(-run "${focus_run}")
    focusflag=(-focus-cap "${focus_cap}")
    echo "focused scenario: -run ${focus_run} (only ${focus_cap} use cases run here; the rest report as skip)" >&2
  fi

  # The S3 Object Lock audit witness, when the scenario has one (empty values
  # otherwise). The witness cases (UC-143, UC-144, UC-263) read and plant heads
  # in the bucket directly, never through a node: the witness exists so a
  # node's account of its history can be checked against a store it cannot
  # rewrite.
  local witness_bucket witness_prefix witness_region
  witness_bucket=$(witness_bucket_of "$scenario")
  witness_prefix=$(TF_DATA_DIR="$sdir" terraform -chdir="$(tf_root "$scenario")" \
    output -raw audit_witness_prefix 2>/dev/null) || witness_prefix=""
  witness_region=$(tfvar_from_files aws_region "$PROD_TFVARS" "$tfvars_file" "${sdir}/override.tfvars")
  # The suite's own AWS calls (those witness reads and plants, and the EC2
  # stop/start helpers) use the SDK's default credential chain. Point it at
  # the profile Terraform provisioned with, when terraform.tfvars names one,
  # so the suite acts as the identity that owns the bucket. Exported only when
  # set: an EMPTY AWS_PROFILE makes the aws CLI look for a profile named "".
  local suite_aws_profile
  suite_aws_profile=$(tfvar_from_files aws_profile "$PROD_TFVARS" "$tfvars_file" "${sdir}/override.tfvars")
  if [[ -n "$suite_aws_profile" ]]; then
    export AWS_PROFILE="$suite_aws_profile"
  fi
  # terraform takes its region from the var-file, not AWS_*, so the suite's own
  # aws CLI calls (the EC2 stop/start failover helpers, the witness S3 reads)
  # have no region unless we export one. Without this every node-kill failover
  # case (UC-58b/c/d) fails with "You must specify a region". witness_region is
  # the scenario's aws_region.
  if [[ -n "$witness_region" ]]; then
    export AWS_REGION="${AWS_REGION:-$witness_region}"
    export AWS_DEFAULT_REGION="${AWS_DEFAULT_REGION:-$witness_region}"
  fi

  # The audit export bucket, for the auditor's tools (UC-279). Empty unless
  # the scenario exports to S3.
  local audit_export_bucket="" audit_export_prefix=""
  if [[ "$caps_audit_export_s3" == "true" ]]; then
    audit_export_bucket=$(TF_DATA_DIR="$sdir" terraform -chdir="$(tf_root "$scenario")" \
      output -raw audit_export_bucket 2>/dev/null) || audit_export_bucket=""
    audit_export_prefix=$(TF_DATA_DIR="$sdir" terraform -chdir="$(tf_root "$scenario")" \
      output -raw audit_export_prefix 2>/dev/null) || audit_export_prefix=""
  fi

    # 150m, not 60m: the 8-member hetero suite runs every disruptive case
    # with real rejoin waits, and T18's first scenario was killed by the 60m
    # timeout one file before UC-170 — the case the run existed to prove. A
    # timeout that truncates the suite reports a partial run as a verdict.
    # Override with AEROL_SUITE_TIMEOUT. (Comments must stay ABOVE this
    # command: a comment line inside a backslash continuation ends it, and
    # every AEROL_* assignment above silently stops applying — which is
    # exactly how this comment first broke the suite.)
  AEROL_BASE_URL="$base_url" AEROL_PAT="$api_token" AEROL_OPERATOR_PAT="$pat" AEROL_SCENARIO="$scenario" \
    AEROL_CAPS="${caps_file}" \
    AEROL_DOMAIN="${leased}" \
    AEROL_EXPECTED_MEMBERS="${expected_members}" \
    AEROL_INTEGRATION_TARGETS="${targets}" \
    AEROL_AUDIT_EXPORT_BUCKET="${audit_export_bucket}" \
    AEROL_AUDIT_EXPORT_PREFIX="${audit_export_prefix}" \
    AEROL_AUDIT_WITNESS_BUCKET="${witness_bucket}" \
    AEROL_AUDIT_WITNESS_PREFIX="${witness_prefix}" \
    AEROL_AUDIT_WITNESS_REGION="${witness_region:-us-east-1}" \
    AEROL_ALLOW_DISRUPTIVE="${allow_disruptive}" \
    AEROL_BENCH="${AEROL_BENCH:-}" \
    AEROL_BENCH_OUT="${bench_out}" \
    AEROL_SIMS="${AEROL_SIMS:-}" \
    AEROL_SIMS_SELECT="${AEROL_SIMS_SELECT:-}" \
    AEROL_CATALOGUE_OUT="${catalogue_out}" \
    AEROL_WASM_MODULE_REF="${wasm_ref}" \
    AEROL_OBS_GRAFANA_URL="${AEROL_OBS_GRAFANA_URL:-}" \
    AEROL_OBS_PUSHGATEWAY_URL="${AEROL_OBS_PUSHGATEWAY_URL:-}" \
    AEROL_PUSHGATEWAY_URL="${AEROL_PUSHGATEWAY_URL:-}" \
    AEROL_SOAK_HOURS="${AEROL_SOAK_HOURS:-}" \
    go test -tags=integration -count=1 ${pflag} ${runflag[@]+"${runflag[@]}"} -timeout="${AEROL_SUITE_TIMEOUT:-150m}" -json ./integration-tests/suite/... > "$json_out"
  local test_rc=$?
  set -e

  # Arch-1 soak: loop short UC-94 passes that atomically merge into the
  # catalogue/bench JSON. Survives a mid-run failure; avoids the 60m hard kill
  # of a single 3–4h test. Density (UC-95) is NOT in the loop — Perf-1 clean
  # window (run once after soak, or in the initial suite pass only).
  local soak_hours="${AEROL_SOAK_HOURS:-0}"
  if [[ "$inconclusive" != "1" && "${AEROL_BENCH:-}" == "1" && "$soak_hours" != "0" && "$soak_hours" != "" ]]; then
    local soak_deadline soak_interval pass=0
    soak_deadline=$(( $(date +%s) + soak_hours * 3600 ))
    soak_interval="${AEROL_SOAK_SAMPLE_INTERVAL:-300}"
    echo "=== soak loop: ${soak_hours}h, interval=${soak_interval}s (UC-94 only; incremental merge) ===" >&2
    while (( $(date +%s) < soak_deadline )); do
      pass=$((pass + 1))
      echo "=== soak pass ${pass} ===" >&2
      set +e
      AEROL_BASE_URL="$base_url" AEROL_PAT="$api_token" AEROL_OPERATOR_PAT="$pat" AEROL_SCENARIO="$scenario" \
        AEROL_CAPS="${caps_file}" \
        AEROL_DOMAIN="${leased}" \
        AEROL_EXPECTED_MEMBERS="${expected_members}" \
        AEROL_INTEGRATION_TARGETS="${targets}" \
        AEROL_BENCH=1 \
        AEROL_BENCH_OUT="${bench_out}" \
        AEROL_BENCH_SAMPLES="${AEROL_BENCH_SAMPLES:-10}" \
        AEROL_CATALOGUE_OUT="${catalogue_out}" \
        AEROL_PUSHGATEWAY_URL="${AEROL_PUSHGATEWAY_URL:-}" \
        AEROL_SIMS=0 \
        go test -tags=integration -count=1 -timeout=60m -v \
          -run '^TestBenchCreateLatency$' \
          ./integration-tests/suite/ || echo "soak pass ${pass} failed (continuing)" >&2
      set -e
      if (( $(date +%s) + soak_interval >= soak_deadline )); then
        break
      fi
      sleep "$soak_interval"
    done
  fi

  # On any suite failure, grab sandboxd + caddy logs from every node BEFORE the
  # EXIT trap tears the boxes down — otherwise a real test failure (as opposed
  # to infra-not-ready above) leaves nothing to debug. Mirrors the inconclusive
  # path's collection.
  if [[ "$test_rc" != "0" ]]; then
    collect_failure_logs "$scenario" "$caps_domain" "$targets" "$pat"
  fi

  # A FILTERED run must not overwrite the scenario's canonical report.
  #
  # gen marks any implemented UC with no test event as "missing", which
  # renders ❌ — correct for a full run (a test that crashed before reporting
  # IS a failure), catastrophic for a partial one: a three-test re-verify
  # rewrote the whole scenario column as failures for ~160 use cases that
  # never ran, and clobbered the good full-run report underneath.
  #
  # Partial runs therefore report under their own name, so reports/index.md
  # shows them as a separate column that is honestly mostly-missing rather
  # than corrupting the real one.
  local report_scenario="$scenario"
  if [[ -n "${AEROL_TEST_RUN:-}" ]]; then
    report_scenario="${scenario}-partial"
    echo "partial run: reporting as ${report_scenario} so ${scenario}'s full report is preserved" >&2
  fi
  AEROL_SCENARIO="$scenario" go run "${HERE}/report" -scenario "$report_scenario" \
    -json "$json_out" -out "${HERE}/reports" ${focusflag[@]+"${focusflag[@]}"}
  if [[ "${AEROL_BENCH:-}" == "1" && -n "$bench_out" ]]; then
    publish_bench_artifacts "$bench_out"
  fi
  if [[ -f "$catalogue_out" ]]; then
    go run "${HERE}/catalogue/cmd/gen" -scenario "$scenario" -in "$catalogue_out" -out "${HERE}/reports" || true
  fi
}

# collect_failure_logs dumps sandboxd + caddy journals/status from every node
# (domain scenarios) or the seed node (IP/local scenarios) into
# reports/<scenario>-failure-logs.txt. Shared by the inconclusive path and the
# suite-failure path so both produce the same artifact.
#
# A cluster that never forms is the hardest failure to debug, and the old
# collector made it nearly impossible: it dumped bare IPs with no hint which
# was the seed/server tier (where gossip + Raft live), and it skipped the seed
# entirely if it wasn't in the nodes[] list. So a hetero-cluster bring-up that
# produced one isolated worker yielded a report of one anonymous node spinning
# "no live server-role control-plane members" with nothing to point at. Now we
# lead with a roster (so "only N of the expected nodes exist" is obvious at a
# glance), label every dump with name+role+seed, always include the seed, dedupe
# by IP, and snapshot each node's own /v1/cluster/members + leader view so a
# split (each node an island) is visible per-node.
collect_failure_logs() {
  local scenario="$1" caps_domain="$2" targets="$3" pat="${4:-}"
  local logfile="${HERE}/reports/${scenario}-failure-logs.txt"
  echo "collecting failure logs -> ${logfile}" >&2
  {
    echo "### failure logs for scenario ${scenario} ($(date -u +%FT%TZ)) ###"

    # Roster first: how many nodes terraform actually produced, and which role
    # each plays. If this shows fewer rows than the scenario expects, the
    # failure is bring-up (partial apply / quota), not cluster logic.
    echo "--- node roster (name / role / seed / public_ip / private_ip) ---"
    echo "$targets" | jq -r '
      (.nodes // [])
      | map([.name, .role, (if .seed then "SEED" else "-" end), .public_ip, .private_ip] | join("\t"))
      | if length == 0 then "(no nodes in integration_targets output)" else .[] end'

    # The seed's PRIVATE IP is what every joiner was told to gossip to
    # (--peers <seed-private-ip>:7001 in the bootstrap template), so it is the
    # right target for each node's reachability probe.
    local seed_ip seed_private_ip
    seed_ip=$(echo "$targets" | jq -r '.seed_ip // empty')
    seed_private_ip=$(echo "$targets" | jq -r --arg s "$seed_ip" '
      ((.nodes // []) | map(select(.public_ip == $s)) | .[0].private_ip) // empty')

    if [[ "$caps_domain" == "true" ]]; then
      # Build a deduped IP list, always including the seed_ip even if it is not
      # present in nodes[] (a partial apply can drop it from the per-node list
      # while seed_ip still resolves). Carry a "name (role)" label per IP.
      declare -A seen=()
      while IFS=$'\t' read -r ip label; do
        [[ -n "$ip" && "$ip" != "null" ]] || continue
        [[ -n "${seen[$ip]:-}" ]] && continue
        seen[$ip]=1
        dump_node_diagnostics "ubuntu@${ip}" "$seed_private_ip" "$label"
        dump_cluster_membership "ubuntu@${ip}" "$pat" "$label"
        dump_service_logs "ubuntu@${ip}" sandboxd 500
        dump_service_logs "ubuntu@${ip}" caddy
      done < <(
        echo "$targets" | jq -r '
          (.nodes // [])[]
          | [.public_ip, ((.name // "?") + " (" + (.role // "?") + (if .seed then ",seed" else "" end) + ")")]
          | @tsv'
        [[ -n "$seed_ip" ]] && printf '%s\t%s\n' "$seed_ip" "seed_ip (fallback)"
      )
    else
      dump_node_diagnostics "ubuntu@${seed_ip}" "$seed_private_ip" "seed"
      dump_cluster_membership "ubuntu@${seed_ip}" "$pat" "seed"
      dump_service_logs "ubuntu@${seed_ip}" sandboxd 500
    fi
  } > "$logfile" 2>&1
}

# collect_logs_only reads an already-applied scenario's TF state and dumps the
# full per-node forensics without provisioning or tearing anything down. Pairs
# with a prior `run.sh <scenario> --keep`: bring the cluster up once, then pull
# logs as many times as you need while you debug.
collect_logs_only() {
  local scenario="$1"
  local sdir="${REPO_ROOT}/integration-tests/.tf/${scenario}"
  local caps_file="${HERE}/scenarios/${scenario}.caps.yml"
  if [[ ! -d "$sdir" ]]; then
    echo "no TF state at ${sdir} — run 'run.sh ${scenario} --keep' first" >&2
    exit 2
  fi
  local targets pat caps_domain
  targets=$(TF_DATA_DIR="$sdir" terraform -chdir="$(tf_root "$scenario")" output -json integration_targets 2>/dev/null) \
    || { echo "could not read integration_targets from ${sdir} — is the cluster still up?" >&2; exit 2; }
  pat=$(yq -r '.cluster.pat_token' "${REPO_ROOT}/config/secrets.yml")
  caps_domain=$(yq -r '.capabilities | contains(["domain"])' "$caps_file" 2>/dev/null || echo true)
  mkdir -p "${HERE}/reports"
  collect_failure_logs "$scenario" "$caps_domain" "$targets" "$pat"
  echo "logs written to ${HERE}/reports/${scenario}-failure-logs.txt" >&2
}

# run_bench_tests executes UC-94/UC-95 (TestBench*) against a ready cluster.
# Caller must set AEROL_BENCH=1 and pass bench_out (absolute path or empty).
run_bench_tests() {
  local scenario="$1" base_url="$2" pat="$3" caps_file="$4" leased="$5"
  local expected_members="$6" wasm_ref="$7" bench_out="$8"

  if [[ -n "$bench_out" && "$bench_out" != /* ]]; then
    bench_out="${REPO_ROOT}/${bench_out}"
  fi
  mkdir -p "$(dirname "$bench_out")" "${HERE}/reports" 2>/dev/null || mkdir -p "${HERE}/reports"
  if [[ -n "$bench_out" ]]; then
    rm -f "$bench_out"
  fi

  local runtimes="${AEROL_BENCH_RUNTIMES:-all advertised}"
  echo "=== benchmark (UC-94/UC-95) against ${base_url}; runtimes=${runtimes}; artifact=${bench_out:-logs only} ===" >&2
  if ! wait_for_health "$base_url" "$pat"; then
    echo "scenario ${scenario}: API not healthy at ${base_url}" >&2
    return 2
  fi
  if [[ -n "$expected_members" ]]; then
    wait_for_members "$base_url" "$pat" "$expected_members" || return 2
  fi

  set +e
  AEROL_BENCH=1 \
  AEROL_BENCH_OUT="${bench_out}" \
  AEROL_BASE_URL="$base_url" \
  AEROL_PAT="$pat" \
  AEROL_SCENARIO="$scenario" \
  AEROL_CAPS="${caps_file}" \
  AEROL_DOMAIN="${leased}" \
  AEROL_EXPECTED_MEMBERS="${expected_members}" \
  AEROL_WASM_MODULE_REF="${wasm_ref}" \
    go test -tags=integration -count=1 -timeout=60m -v \
      -run 'TestBench' \
      ./integration-tests/suite/...
  local test_rc=$?
  set -e
  if [[ -n "$bench_out" && -f "$bench_out" ]]; then
    publish_bench_artifacts "$bench_out"
  fi
  if [[ "$test_rc" != "0" ]]; then
    return "$test_rc"
  fi
  if [[ -n "$bench_out" && ! -f "$bench_out" ]]; then
    echo "bench tests finished but artifact missing at ${bench_out}" >&2
    return 2
  fi
  return 0
}

# bench_cluster_ready is true when TF state exists and the API answers health.
bench_cluster_ready() {
  local scenario="$1"
  local sdir="${REPO_ROOT}/integration-tests/.tf/${scenario}"
  [[ -d "$sdir" ]] || return 1
  local targets pat base_url
  targets=$(TF_DATA_DIR="$sdir" terraform -chdir="$(tf_root "$scenario")" output -json integration_targets 2>/dev/null) \
    || return 1
  base_url=$(echo "$targets" | jq -r '.base_url // empty')
  [[ -n "$base_url" ]] || return 1
  pat=$(yq -r '.cluster.pat_token' "${REPO_ROOT}/config/secrets.yml")
  wait_for_health "$base_url" "$pat" 60
}

# run_bench_only re-runs UC-94/UC-95 against an already-provisioned scenario
# (brought up with --keep). Loads API URL + domain from TF state so the operator
# does not have to hand-export AEROL_BASE_URL / AEROL_CAPS / AEROL_PAT.
run_bench_only() {
  local scenario="$1"
  local sdir="${REPO_ROOT}/integration-tests/.tf/${scenario}"
  local caps_file="${HERE}/scenarios/${scenario}.caps.yml"
  if [[ ! -d "$sdir" ]]; then
    echo "no TF state at ${sdir} — run 'make integration-${scenario} keep' (or integration-benchmark keep) first" >&2
    exit 2
  fi
  if [[ ! -f "$caps_file" ]]; then
    echo "scenario ${scenario}: missing ${caps_file}" >&2
    exit 2
  fi

  local targets pat base_url leased
  targets=$(TF_DATA_DIR="$sdir" terraform -chdir="$(tf_root "$scenario")" output -json integration_targets 2>/dev/null) \
    || { echo "could not read integration_targets from ${sdir} — is the cluster still up?" >&2; exit 2; }
  pat=$(yq -r '.cluster.pat_token' "${REPO_ROOT}/config/secrets.yml")
  base_url=$(echo "$targets" | jq -r '.base_url // empty')
  leased=$(echo "$targets" | jq -r '.domain // empty')
  if [[ -z "$base_url" ]]; then
    echo "integration_targets has no base_url — is this a local-mode scenario?" >&2
    exit 2
  fi

  local caps_wasm expected_members
  caps_wasm=$(yq -r '.capabilities | contains(["wasm"])' "$caps_file")
  expected_members=$(yq -r '.expected_members // ""' "$caps_file")
  local wasm_ref=""
  [[ "$caps_wasm" == "true" ]] && wasm_ref="${AEROL_WASM_MODULE_REF:-python}"
  if [[ "$caps_wasm" == "true" ]] && is_stale_wasm_snapshot_ref "$wasm_ref"; then
    wasm_ref="python"
  fi

  local bench_out="${AEROL_BENCH_OUT:-integration-tests/reports/${scenario}-bench.json}"
  local caps_domain
  caps_domain=$(yq -r '.capabilities | contains(["domain"])' "$caps_file" 2>/dev/null || echo true)
  set +e
  run_bench_tests "$scenario" "$base_url" "$pat" "$caps_file" "$leased" \
    "$expected_members" "$wasm_ref" "$bench_out"
  local test_rc=$?
  set -e
  if [[ "$test_rc" != "0" ]]; then
    collect_failure_logs "$scenario" "$caps_domain" "$targets" "$pat"
    return "$test_rc"
  fi
  return 0
}

# run_obs_snapshot_only renders D1/D2/D5/D6/D11 (and optional others) via
# Grafana's image renderer on a keep-provisioned obs node, then scp's PNGs into
# integration-tests/reports/obs/.
run_obs_snapshot_only() {
  local scenario="$1"
  local sdir="${REPO_ROOT}/integration-tests/.tf/${scenario}"
  if [[ ! -d "$sdir" ]]; then
    echo "no TF state at ${sdir} — provision with keep first" >&2
    exit 2
  fi
  local targets grafana_url obs_ip pw
  targets=$(TF_DATA_DIR="$sdir" terraform -chdir="$(tf_root "$scenario")" output -json integration_targets 2>/dev/null) \
    || { echo "could not read integration_targets" >&2; exit 2; }
  grafana_url=$(echo "$targets" | jq -r '.grafana_url // empty')
  obs_ip=$(echo "$targets" | jq -r '.obs_public_ip // empty')
  if [[ -z "$grafana_url" || -z "$obs_ip" ]]; then
    echo "obs not deployed for ${scenario} (grafana_url/obs_public_ip empty)" >&2
    exit 2
  fi
  pw=$(TF_DATA_DIR="$sdir" terraform -chdir="$(tf_root "$scenario")" output -raw grafana_admin_password 2>/dev/null || true)
  local out_dir="${HERE}/reports/obs"
  mkdir -p "$out_dir"
  local uids=(
    aerolvm-d1-executive aerolvm-d2-capability aerolvm-d5-cluster aerolvm-d6-capacity
    aerolvm-d3-boot aerolvm-d4-pools aerolvm-d7-ingress aerolvm-d8-wake
    aerolvm-d9-security aerolvm-d10-sims aerolvm-d11-cost
  )
  # Prefer UIDs that exist; ignore render failures per-board so one missing board
  # does not kill the asset pull.
  echo "=== capturing Grafana snapshots from ${grafana_url} → ${out_dir} ===" >&2
  for uid in "${uids[@]}"; do
    local remote="/tmp/${uid}.png"
    # Render via Grafana on the obs host (renderer is loopback-only).
    if ssh "${SSH_OPTS[@]}" "ubuntu@${obs_ip}" \
      "curl -sf -u admin:${pw} -o '${remote}' \
        'http://127.0.0.1:3000/render/d/${uid}?orgId=1&from=now-3h&to=now&width=1600&height=900&tz=UTC' \
        || curl -sf -u admin:${pw} -o '${remote}' \
        'http://127.0.0.1:3000/render/d-solo/${uid}/panel-1?orgId=1&from=now-3h&to=now&width=1600&height=900'"; then
      scp "${SSH_OPTS[@]}" "ubuntu@${obs_ip}:${remote}" "${out_dir}/${uid}.png" || true
      echo "snapshot: ${uid}.png" >&2
    else
      echo "snapshot skip: ${uid} (render failed)" >&2
    fi
  done
  # Also dump a Grafana snapshot JSON for D1 (shareable, self-contained).
  ssh "${SSH_OPTS[@]}" "ubuntu@${obs_ip}" \
    "curl -sf -u admin:${pw} -H 'Content-Type: application/json' \
      -d '{\"dashboard\":{\"uid\":\"aerolvm-d1-executive\"},\"name\":\"itest-d1\",\"expires\":0}' \
      http://127.0.0.1:3000/api/snapshots" > "${out_dir}/d1-snapshot.json" 2>/dev/null || true
  echo "obs snapshots in ${out_dir}" >&2
}

# These modes read or load the stack behind the shared state key, which may be
# another worktree's.
if [[ "$COLLECT_LOGS_ONLY" == "1" || "$OBS_SNAPSHOT_ONLY" == "1" || "$BENCH_ONLY" == "1" ]]; then
  refuse_if_scenario_held "$SCENARIO" || exit 1
fi

if [[ "$COLLECT_LOGS_ONLY" == "1" ]]; then
  collect_logs_only "$SCENARIO"
elif [[ "$OBS_SNAPSHOT_ONLY" == "1" ]]; then
  run_obs_snapshot_only "$SCENARIO"
elif [[ "$BENCH_ONLY" == "1" ]]; then
  if bench_cluster_ready "$SCENARIO"; then
    run_bench_only "$SCENARIO"
  else
    run_one "$SCENARIO"
  fi
elif [[ "$SCENARIO" == "all" ]]; then
  for s in local-mode single-node single-node-wasm single-node-isolate single-node-isolate-jail single-node-isolate-jail-jitless single-node-private-cloud cluster-3-mixed cluster-3-mixed-docker cluster-3-mixed-wasm cluster-3-mixed-fc cluster-3-mixed-gvisor cluster-hetero single-node-fc single-node-fc-arm64 cluster-arm64 cluster-mixed-benchmark-with-obs; do
    ( run_one "$s" )
  done
else
  run_one "$SCENARIO"
fi
