# proof.sh: the scenario checks of the M2-on-EKS run (README.md beside it
# has the matrix). m2-eks.sh sources it after ../m1/m1-lib.sh, whose
# helpers it uses: api, create, sh_in, answers, owner, start_counter,
# count_of, api_cordon, node_cordon, worker_pods, machine_of, worker_on,
# uid_of, serving, node_sh, wait_until, result.
# shellcheck shell=bash disable=SC2154
# (SC2154: sd, dry, name, workers, gw_lport and the rest are m2-eks.sh's and
# m1-lib.sh's, set before this is sourced.)
#
# Each check writes result lines: PASS, FAIL, NOT-PROVEN (it ran but could
# not show what it is for; it fails nothing), INFO or SKIP. A line's item is
# <phase>-<scenario>, as the matrix names it. Every sandbox a check makes is
# written down (made) and deleted at the check's end (drop_made), or by the
# check's exit handler if it stops part way.
#
# Names of locals never shadow m1-lib.sh's globals (name, sd, dry, ns,
# workers, cname, release, sha): a function called from here would read the
# local (the M4 kit's m4p-1205f bug).

# The image every VM boots: small, on ECR Public (no Docker Hub limits).
VM_IMAGE="$ALPINE"

# vm <runtime> [extra json]: a create body for one VM of 1 vCPU and 512 MiB
# (Nitro's floor is 256 MiB, in 2 MiB steps). That is the Nitro parked
# pool's shape (values-nitro.yaml), so on Nitro most such creates take a
# parked VM (#1668).
vm() { echo "{\"runtime\":\"$1\",\"image\":\"$VM_IMAGE\",\"cpu\":1,\"memory_mb\":512${2:+,$2}}"; }
# cold_vm <runtime>: the same at 768 MiB, a shape no parked or warm pool
# holds (the bench's cold creates use it too), for a check that finds a
# VM's process on the machine by its sandbox ID. A claimed parked VM keeps
# running under the parked ID it booted with (its Firecracker command line
# says nitropark-<hex>, never the sandbox ID), so a grep for the sandbox
# ID would find nothing and prove nothing.
cold_vm() { echo "{\"runtime\":\"$1\",\"image\":\"$VM_IMAGE\",\"cpu\":1,\"memory_mb\":768}"; }
# parked_ids <machine>: the nitropark-<hex> IDs in the machine's process
# command lines now (its worker's parked VMs, claimed or not), on one
# line. It fails when the read did not run: node_sh prints a note instead
# of failing, so the machine's shell ends with a marker line, which tells
# a read that found none from one that never ran.
parked_ids() {
  [[ "$dry" == 1 ]] && return 0
  local o
  o="$(node_sh "$1" "grep -aoh '[n]itropark-[0-9a-f]*' /proc/[0-9]*/cmdline 2>/dev/null | sort -u; echo PARKED-READ-DONE")"
  grep -qx 'PARKED-READ-DONE' <<<"$o" || return 1
  { grep -E '^nitropark-[0-9a-f]+$' <<<"$o" || true; } | tr '\n' ' ' | sed 's/ *$//'
}

# ev <file> / ev_add <file>: stdin, masked (each 12-digit number, the form
# of an account ID, written as <account>), into an evidence file. Every
# evidence write of the kit goes through these or through masked itself
# (TestM2EKSEvidenceIsMasked); a cut comes after the mask, so an ID cut in
# two never shows half. mask_tree masks what m1-lib.sh's helpers wrote
# (verify, creates.log, diag) in place.
ev() { masked > "$1"; }
ev_add() { masked >> "$1"; }
mask_tree() {
  [[ -d "$1" ]] || return 0
  find "$1" -type f -exec perl -pi -e 's/(?<![0-9])[0-9]{12}(?![0-9])/<account>/g' {} + 2>/dev/null || true
}

# made <id>: a sandbox this check made, deleted by drop_made. Only an ID of the
# shape AerolVM gives (letters, digits, - and _, at most 64) is kept:
# drop_made reads the list unquoted, and an ID taken from a line of text
# (conf_wall reads it from verify's output) must never carry a space, a *
# or anything else the shell would act on.
made() { [[ ! "${1:-}" =~ ^[A-Za-z0-9_-]{1,64}$ ]] || echo "$1" >> "$sd/check-sandboxes"; }
drop_made() {
  [[ -s "$sd/check-sandboxes" ]] || return 0
  local sid
  for sid in $(sort -u "$sd/check-sandboxes"); do api DELETE "/v1/sandboxes/$sid" >/dev/null || true; done
  : > "$sd/check-sandboxes"
}

# pin_to <worker> <cmd...>: runs cmd while every other worker takes no new
# sandbox (AerolVM's admission-only cordon), so a create lands on <worker>.
# The cordons are lifted whatever cmd returns; check_exit lifts any left.
pin_to() {
  local w="$1" p rc=0
  shift
  for p in $(worker_pods); do [[ "$p" == "$w" ]] || api_cordon "$p"; done
  "$@" || rc=$?
  for p in $(worker_pods); do [[ "$p" == "$w" ]] || api_uncordon "$p"; done
  return "$rc"
}

zone_of() { # zone_of <machine>
  [[ "$dry" == 1 ]] && { echo us-east-1a; return 0; }
  kr get node "$1" -o jsonpath='{.metadata.labels.topology\.kubernetes\.io/zone}'
}
# worker_in_zone <zone>: a worker pod whose machine is in that zone (in a
# dry run, the first worker).
worker_in_zone() {
  local p
  for p in $(worker_pods); do
    if [[ "$dry" == 1 ]] || [[ "$(zone_of "$(machine_of "$p")")" == "$1" ]]; then echo "$p"; return 0; fi
  done
  return 1
}
# other_worker <worker>: a Serving worker that is not <worker>.
other_worker() {
  local p
  for p in $(worker_pods); do
    [[ "$p" == "$1" ]] && continue
    if [[ "$dry" == 1 ]] || serving "$p"; then echo "$p"; return 0; fi
  done
  return 1
}
first_worker() {
  local p
  for p in $(worker_pods); do
    if [[ "$dry" == 1 ]] || serving "$p"; then echo "$p"; return 0; fi
  done
  return 1
}
boot_id() { sh_in "$1" 'cat /proc/sys/kernel/random/boot_id' | tr -d '\n'; }
# idpat <id>: a grep pattern for a sandbox ID that does not match itself
# ("[a]bc" finds "abc"), so a machine-side grep over /proc/*/cmdline does
# not find the shell that runs it.
idpat() { [[ -n "${1:-}" ]] || { echo '[n]o-such-sandbox'; return 0; }; echo "[${1:0:1}]${1:1}"; }
# placement_of <id>: GET /v1/cluster/placements/<id>'s JSON (owner.node_id,
# orphaned, orphaned_owner_node_id: pkg/api/v1 placementResponse), or
# nothing for no id or no answer.
placement_of() {
  [[ -n "${1:-}" && "$dry" != 1 ]] || return 0
  local out
  out="$(api GET "/v1/cluster/placements/$1")"
  [[ "$(code_of "$out")" == 200 ]] && body_of "$out"
  return 0
}
# status_of / runtime_of <id>: nothing for no id (GET /v1/sandboxes/ would
# answer a 404 page, which jq cannot read).
status_of() { [[ -n "${1:-}" ]] || return 0; body_of "$(api GET "/v1/sandboxes/$1")" | jq -r '.status // ""' 2>/dev/null || true; }
runtime_of() { [[ -n "${1:-}" ]] || return 0; body_of "$(api GET "/v1/sandboxes/$1")" | jq -r '.runtime // ""' 2>/dev/null || true; }
pod_gone() { [[ "$dry" == 1 ]] && return 0; ! kr -n "$workers" get pod "$1" >/dev/null 2>&1; }
new_on() { local p; p="$(worker_on "$1")"; [[ -n "$p" && "$p" != "$2" ]] && serving "$p"; }
moved_and_answers() { local o; o="$(owner "$1")"; [[ -n "$o" && "$o" != "$2" ]] && answers "$1"; }
# kept_counting <after> <before> <t0>: the counter went on while the
# sandbox moved (at least half a count a second since t0).
kept_counting() {
  [[ "$dry" == 1 ]] && return 0
  [[ "${1:-}" =~ ^[0-9]+$ && "${2:-}" =~ ^[0-9]+$ && "${3:-}" =~ ^[0-9]+$ ]] || return 1
  (( $1 >= $2 + ($(now) - $3) / 2 ))
}
# reach <id> <host> <port>: REACHED when the sandbox opens a TCP connection
# there within 5 s, BLOCKED when it does not, "" when the API did not run
# the command at all (busybox nc: -w bounds the connect).
reach() { sh_in "$1" "nc -w 5 $2 $3 </dev/null >/dev/null 2>&1 && echo REACHED || echo BLOCKED" | tr -d '\n'; }
# wants <item> <got> <want> <detail>: PASS when got is want; NOT-PROVEN when
# the API ran nothing (got empty); FAIL otherwise.
wants() {
  if [[ -z "$2" ]]; then result NOT-PROVEN "$1" "the check could not run in the sandbox (no answer): $4"
  elif [[ "$2" == "$3" ]]; then result PASS "$1" "$4"
  else result FAIL "$1" "$4: got $2, want $3"; fi
}

# switch_machine <machine> <label>: cordon the machine; the operator
# decommissions its worker, which moves (or recreates) its sandboxes; once
# the worker's pod is gone, uncordon, and wait (900 s at most) for the
# new worker Serving: on that machine, or, if Karpenter removes the empty
# machine (switch_back), on another one, with the pool back to size. As
# m1-eks.sh does it.
switch_machine() {
  local m="$1" label="$2" old t0 before need to
  old="$(worker_on "$m")"
  before="$(worker_pods | tr '\n' ' ')"; need="$(serving_workers)"
  [[ -n "${before// /}" && "$need" -gt 0 ]] || say "$label: the workers before the switch could not be read; only a new worker on $m ends the wait"
  t0=$(now)
  say "$label: cordon $m (worker $old)"
  node_cordon "$m"
  if ! wait_until 1500 "$old decommissioned and its pod gone" pod_gone "$old"; then
    node_uncordon "$m" || true
    return 1
  fi
  say "$label: $old gone after $(( $(now) - t0 ))s; uncordon $m"
  node_uncordon "$m" || true
  wait_until 900 "a new worker Serving on $m, or elsewhere if $m is removed" switch_back "$m" "$old" "$before" "$need" || return 1
  to="$(switched_to "$m" "$old" "$before")"
  say "$label: ${to% *} Serving on ${to#* } $(( $(now) - t0 ))s after the cordon"
}

# --- cluster scenarios (both VM runtimes) ----------------------------------
# c_zones <phase> <runtime>: one VM in each of the run's zones, each on a
# worker there, each answering.
c_zones() {
  local p="$1" rt="$2" z w sid got=0 want=0 out="$sd/evidence/$1-zones.txt"
  : > "$out"
  for z in $(tfout zones | jq -r '.[]'); do
    want=$((want + 1))
    if ! w="$(worker_in_zone "$z")"; then echo "$z: no worker" | ev_add "$out"; continue; fi
    sid="$(pin_to "$w" create "$(vm "$rt")")"; made "$sid"
    if [[ -n "$sid" ]] && { [[ "$dry" == 1 ]] || { [[ "$(owner "$sid")" == "$w" ]] && answers "$sid"; }; }; then
      got=$((got + 1)); echo "$z: $sid on $w, answering" | ev_add "$out"
    else echo "$z: ${sid:-no sandbox} not on $w or not answering" | ev_add "$out"; fi
  done
  if [[ "$got" == "$want" && "$want" -ge 2 ]]; then result PASS "$p-zones" "$(tr '\n' ';' < "$out")"
  else result FAIL "$p-zones" "$got of $want zones: $(tr '\n' ';' < "$out")"; fi
  drop_made
}

# c_default_runtime <phase>: a create that names no runtime gets the
# install's default (worker.defaultRuntime: gvisor), never the pool's VM
# runtime and never runc (#1635).
c_default_runtime() {
  local p="$1" sid got
  sid="$(create "{\"image\":\"$VM_IMAGE\",\"cpu\":0.25,\"memory_mb\":256}")"; made "$sid"
  got="$(runtime_of "$sid")"
  if [[ "$got" == gvisor ]]; then result PASS "$p-default-runtime" "a create with no runtime ran on gvisor (worker.defaultRuntime)"
  else result FAIL "$p-default-runtime" "a create with no runtime: ${sid:-no sandbox}, runtime ${got:-unknown}"; fi
  drop_made
}

# c_egress <phase> <runtime>: what a VM may reach. Two controls first (the
# public internet over plain HTTP, and a TCP connection with nc): without
# them every "blocked" below proves nothing. Then: the instance metadata
# service (AWS: a Nitro VM routed by its parent reaches the parent's IMDS
# unless the parent drops it), the
# Kubernetes API's Service address, another worker's pod address, another
# VM on the same worker, and a block-all VM reaching the internet.
c_egress() {
  local p="$1" rt="$2" w1 w2 a a2 c ok kip wip vip
  w1="$(first_worker)" || { result FAIL "$p-egress" "no Serving worker"; return 0; }
  w2="$(other_worker "$w1")" || { result FAIL "$p-egress" "no second Serving worker"; return 0; }
  a="$(pin_to "$w1" create "$(vm "$rt")")"; made "$a"
  a2="$(pin_to "$w1" create "$(vm "$rt")")"; made "$a2"
  c="$(pin_to "$w1" create "$(vm "$rt" '"network_block_all":true')")"; made "$c"
  ok="$(sh_in "$a" 'wget -q -T 8 -O /dev/null http://example.com/ && echo REACHED || echo BLOCKED' | tr -d '\n')"
  if [[ "$dry" != 1 && "$ok" != REACHED ]]; then
    result NOT-PROVEN "$p-egress" "the control failed (the VM reached no public site: ${ok:-no answer}); the blocks below would prove nothing"
    drop_made
    return 0
  fi
  [[ "$dry" == 1 ]] || result PASS "$p-egress-control" "a VM on $w1 reaches a public site"
  # The nc checks need nc to work: a TCP connect to a public site first.
  # Without it, a missing nc would read as BLOCKED everywhere.
  if [[ "$dry" == 1 || "$(reach "$a" example.com 80)" == REACHED ]]; then
    # The metadata service by a TCP connection, not an HTTP GET: the
    # machines require IMDSv2 tokens (httpTokens: required), so a VM that
    # does reach it gets 401 to a token-less GET, and wget would call that
    # blocked. Any connection made is a reach.
    wants "$p-egress-imds" "$(reach "$a" 169.254.169.254 80)" BLOCKED "a VM and the instance metadata service (a TCP connection to 169.254.169.254:80)"
    kip=""; [[ "$dry" == 1 ]] || kip="$(kr -n default get svc kubernetes -o jsonpath='{.spec.clusterIP}')"
    wants "$p-egress-kubeapi" "$(reach "$a" "${kip:-10.100.0.1}" 443)" BLOCKED "a VM and the Kubernetes API (${kip:-dry}:443)"
    wip=""; [[ "$dry" == 1 ]] || wip="$(kr -n "$workers" get pod "$w2" -o jsonpath='{.status.podIP}')"
    wants "$p-egress-other-worker" "$(reach "$a" "${wip:-10.80.0.2}" 21212)" BLOCKED "a VM on $w1 and worker $w2's pod (${wip:-dry}:21212)"
  else
    result NOT-PROVEN "$p-egress-imds" "nc in the VM made no TCP connection to a public site; the nc checks would prove nothing"
    result NOT-PROVEN "$p-egress-kubeapi" "nc in the VM made no TCP connection to a public site; the nc checks would prove nothing"
    result NOT-PROVEN "$p-egress-other-worker" "nc in the VM made no TCP connection to a public site"
  fi
  # Another VM on the same worker: a listener there, checked from inside
  # it first (the listener runs), then from the first VM.
  sh_in "$a2" 'setsid nohup sh -c "while :; do nc -l -p 8080 </dev/null >/dev/null 2>&1; done" </dev/null >/dev/null 2>&1 & echo started' >/dev/null || true
  vip="$(sh_in "$a2" "ip -4 addr show eth0 | awk '/inet /{print \$2}' | cut -d/ -f1" | tr -d '\n')"
  if [[ "$dry" == 1 || "$(reach "$a2" 127.0.0.1 8080)" == REACHED ]]; then
    wants "$p-isolation-vm-to-vm" "$(reach "$a" "${vip:-172.16.0.2}" 8080)" BLOCKED "two VMs on $w1 (${vip:-dry}:8080)"
  else result NOT-PROVEN "$p-isolation-vm-to-vm" "the listener in the second VM did not answer even from inside it"; fi
  wants "$p-egress-block-all" "$(sh_in "$c" 'wget -q -T 8 -O /dev/null http://example.com/ && echo REACHED || echo BLOCKED' | tr -d '\n')" BLOCKED \
    "a network_block_all VM and a public site"
  drop_made
}

# c_recreate_refused <phase> <runtime>: on Nitro the product refuses a
# failover.policy=recreate create on a node that writes the ownership lease
# file, as every Kubernetes worker does (Service.refuseUnfencedRecreate): a
# Nitro VM's CPUs are in no cgroup of the node, so its runtime supervisor
# could not stop the VM if the node lost the cluster, and a recreated copy
# could run beside it. Run m2e-1207b's nitro-failover, nitro-drain-recreate
# and nitro-lease all failed on that 400. A 400 with that reason passes, as
# nitro-no-snapshot does; a VM made (2xx) or any other answer fails. The
# API's error writer cuts a message to its first 200 bytes
# (pkg/api/apihttp/classify.go truncate), and the reason in parentheses
# ("a Nitro VM's CPUs are not in any cgroup of this node") comes after
# that: run m2e-1208a's right answer failed on it. So the check matches
# the two phrases inside the cut that name this refusal, on the whole
# message the API returns; only what the line shows is cut by the kit
# (TestM2EKSKitPhrasesAreTheProducts builds the message from the product's
# own source and cuts it as the API does).
c_recreate_refused() {
  local p="$1" rt="$2" out code msg sid
  out="$(api POST /v1/sandboxes "$(vm "$rt" '"failover":{"policy":"recreate"}')")"
  code="$(code_of "$out")"
  sid="$(body_of "$out" | jq -r '.id // ""' 2>/dev/null || true)"; made "$sid"
  msg="$(body_of "$out" | jq -r '.error // .message // empty' 2>/dev/null || true)"
  if [[ "$dry" == 1 ]] || [[ "$code" == 400 && "$msg" == *"failover.policy=recreate is not available for runtime \"$rt\" on this node"* &&
    "$msg" == *"its runtime supervisor could not stop such a sandbox alone"* ]]; then
    result PASS "$p-recreate-refused" "a failover.policy=recreate create refused with $code: $(masked <<<"$msg" | head -c 400)"
  elif [[ "$code" =~ ^2 ]]; then
    result FAIL "$p-recreate-refused" "a failover.policy=recreate VM was made (${sid:-no id}, $code) on a node whose runtime supervisor cannot stop it alone"
  else result FAIL "$p-recreate-refused" "want 400 saying recreate is not available for runtime \"$rt\" on this node, as its runtime supervisor could not stop such a sandbox alone; got $code: $(if [[ -n "$msg" ]]; then masked <<<"$msg"; else body_of "$out" | masked; fi | head -c 400)"; fi
  drop_made
}

# c_failover <phase> <runtime>: a failover.policy=recreate VM, its worker's
# pod deleted: the cluster makes it again on another worker, and it answers.
# KVM only: Nitro refuses such a VM (c_recreate_refused).
c_failover() {
  local p="$1" rt="$2" w m sid t0
  w="$(first_worker)" || { result FAIL "$p-failover" "no Serving worker"; return 0; }
  m="$(machine_of "$w")"
  sid="$(pin_to "$w" create "$(vm "$rt" '"failover":{"policy":"recreate"}')")"; made "$sid"
  [[ -n "$sid" ]] || { result FAIL "$p-failover" "no sandbox to fail over"; return 0; }
  # The delete guard (C26) refuses a plain delete; the check means it.
  k -n "$workers" annotate pod "$w" aerolvm.io/force-delete=true --overwrite >/dev/null
  t0=$(now)
  k -n "$workers" delete pod "$w" --wait=false >/dev/null
  if wait_until 600 "$sid made again on another worker, answering" moved_and_answers "$sid" "$w"; then
    result PASS "$p-failover" "$sid: worker $w deleted; made again on $(owner "$sid") in $(( $(now) - t0 ))s"
  else result FAIL "$p-failover" "$sid not made again elsewhere within 600 s (owner now $(owner "$sid"))"; fi
  wait_until 900 "a new worker on $m Serving" new_on "$m" "$w" || say "failover: no new worker on $m yet"
  drop_made
}

# c_drain <phase> <runtime>: a worker's machine cordoned (the operator
# decommissions the worker). KVM: the VM moves with its memory: the same
# boot ID, and a counter (start_counter) that kept counting; with no counter
# running, NOT-PROVEN and why. Nitro (direct): no memory moves (AWS), and
# no recreate VM (c_recreate_refused), so only a VM with no failover policy.
# The product does not move such a VM. The leader keeps it "remaining"
# until the pool's decommission deadline (10 minutes, values-nitro.yaml),
# then stops it; the operator deletes the node (DeleteNode, force) before
# its pod, and that orphans the placement: no owner, orphaned true, and
# orphaned_owner_node_id the old worker (internal/cluster/dead_owner.go).
# The kit reads the placement once the old pod is gone, so it passes when
# the drained worker still owns it, or the placement is orphaned from that
# worker; another owner (now, or the one it was orphaned from) fails; a
# placement it cannot read is NOT-PROVEN.
# The status is written down, not judged: with the worker gone, the
# sandbox's row went with it.
c_drain() {
  local p="$1" rt="$2" w m s n c0 c1 b0 b1 t0 dst nocount=""
  w="$(first_worker)" || { result FAIL "$p-drain" "no Serving worker"; return 0; }
  m="$(machine_of "$w")"
  if [[ "$rt" == firecracker ]]; then
    s="$(pin_to "$w" create "$(vm "$rt")")"; made "$s"
    start_counter "$s" || nocount="$counter_why"
    [[ "$dry" == 1 ]] || sleep 15
    b0="$(boot_id "$s")"; c0="$(count_of "$s" || true)"; t0=$(now)
    switch_machine "$m" "$p-drain" || say "$p-drain: the machine did not come back as asked; the move is still judged"
    dst="$(owner "$s")"; c1="$(count_of "$s" || true)"; b1="$(boot_id "$s")"
    if [[ "$dry" == 1 ]] || [[ -n "$dst" && "$dst" != "$w" && -n "$b0" && "$b0" == "$b1" ]] && kept_counting "$c1" "$c0" "$t0"; then
      result PASS "$p-move-memory" "$s moved $w -> $dst with its memory: boot ID kept, counter $c0 -> $c1 over $(( $(now) - t0 ))s"
    elif [[ -n "$nocount" && -n "$dst" && "$dst" != "$w" && -n "$b0" && "$b0" == "$b1" ]]; then
      result NOT-PROVEN "$p-move-memory" "$s moved $w -> $dst and kept its boot ID, but no counter ran, so the memory is not proven: $nocount"
    else result FAIL "$p-move-memory" "$s: owner $w -> ${dst:-none}, boot ID ${b0:-?} -> ${b1:-?}, counter ${c0:-?} -> ${c1:-?}"; fi
  else
    local own0 own st pl orph oown
    n="$(pin_to "$w" create "$(vm "$rt")")"; made "$n"
    [[ "$dry" == 1 || -n "$n" ]] || { result FAIL "$p-drain-no-policy" "the create on $w gave no sandbox (see evidence/creates.log)"; drop_made; return 0; }
    own0="$(owner "$n")"; t0=$(now)
    switch_machine "$m" "$p-drain" || say "$p-drain: the machine did not come back as asked; the drain is still judged"
    pl="$(placement_of "$n")"; st="$(status_of "$n")"
    own="$(jq -r '.owner.node_id // ""' <<<"$pl" 2>/dev/null || true)"
    orph="$(jq -r '.orphaned // false' <<<"$pl" 2>/dev/null || true)"
    oown="$(jq -r '.orphaned_owner_node_id // ""' <<<"$pl" 2>/dev/null || true)"
    echo "placement after the drain: ${pl:-none}; status ${st:-unknown}" | ev "$sd/evidence/$p-drain-no-policy.txt"
    if [[ "$dry" == 1 ]] || [[ "$own0" == "$w" && "$own" == "$w" ]]; then
      result PASS "$p-drain-no-policy" "$n (no failover policy) was not moved when $w was drained, as decommission does for such a VM: its placement still names $w (status ${st:-unknown}, $(( $(now) - t0 ))s)"
    elif [[ "$own0" == "$w" && -z "$own" && "$orph" == true && "$oown" == "$w" ]]; then
      result PASS "$p-drain-no-policy" "$n (no failover policy) was not moved when $w was drained: its placement was orphaned from $w when the node was deleted, as decommission does for such a VM (status ${st:-unknown}, $(( $(now) - t0 ))s)"
    elif [[ -n "$own" && "$own" != "$w" ]]; then
      result FAIL "$p-drain-no-policy" "$n (no failover policy) moved $w -> $own when $w was drained (status ${st:-unknown})"
    elif [[ "$orph" == true && -n "$oown" && "$oown" != "$w" ]]; then
      result FAIL "$p-drain-no-policy" "$n (no failover policy) moved $w -> $oown when $w was drained, and was then orphaned from $oown (status ${st:-unknown})"
    else result NOT-PROVEN "$p-drain-no-policy" "$n: owner before the drain ${own0:-unknown}, after ${own:-unknown}, orphaned ${orph:-unknown} from ${oown:-unknown} (status ${st:-unknown}): the placement could not show it was not moved"; fi
  fi
  drop_made
}

# c_lost_worker <phase> <runtime>: a worker pod force-deleted with two VMs
# running leaves nothing of the old pod on its machine: no mount, network
# namespace, pod folder, cgroup or process of it, no Firecracker process
# of either VM, and (Nitro) none of the old worker's parked VMs. The two
# VMs are cold_vm's shape, so no pool answers them and their processes
# carry their sandbox IDs. The parked VMs are found by the nitropark IDs
# the machine ran before the delete: a new worker's parked VMs get new
# IDs, so they do not count. The IDs are read twice, after the creates and
# again just before the delete, and both count: a refill that boots a VM
# between the two is caught. On Nitro the pool holds 2, so a read that
# did not run, or two that found none, proves nothing about the parked
# VMs: NOT-PROVEN, unless something else was left (FAIL). KVM has no
# parked pool and reads none.
c_lost_worker() {
  local p="$1" rt="$2" w m uid u s1 s2 newuid check pk="" i out="$sd/evidence/$1-lost-worker.txt"
  local nitro="" ids1="" ids2="" ids="" why=""
  [[ "$rt" == firecracker-nitro ]] && nitro=1
  w="$(first_worker)" || { result FAIL "$p-lost-worker" "no Serving worker"; return 0; }
  m="$(machine_of "$w")"; uid="$(uid_of "$w")"; u="${uid//-/_}"
  s1="$(pin_to "$w" create "$(cold_vm "$rt")")"; made "$s1"
  s2="$(pin_to "$w" create "$(cold_vm "$rt")")"; made "$s2"
  if [[ -n "$nitro" ]]; then ids1="$(parked_ids "$m")" || why+="the parked-ID read after the creates did not run; "; fi
  k -n "$workers" annotate pod "$w" aerolvm.io/force-delete=true --overwrite >/dev/null
  if [[ -n "$nitro" ]]; then ids2="$(parked_ids "$m")" || why+="the parked-ID read just before the delete did not run; "; fi
  ids="$(tr ' ' '\n' <<<"$ids1 $ids2" | grep -E '^nitropark-' | sort -u | tr '\n' ' ' | sed 's/ *$//' || true)"
  [[ -n "$nitro" && -z "$why" && -z "$ids" && "$dry" != 1 ]] && why="no parked VM on the machine in either read (the pool holds 2); "
  for i in $ids; do pk+=" -e '$(idpat "$i")'"; done
  if ! k -n "$workers" delete pod "$w" --grace-period=0 --force --wait=true --timeout=180s >/dev/null; then
    result FAIL "$p-lost-worker" "the pod did not go within 180 s"; drop_made; return 0
  fi
  [[ "$dry" == 1 ]] || sleep 30
  newuid="$(kr -n "$workers" get pods -l app.kubernetes.io/component=worker --field-selector "spec.nodeName=$m" -o jsonpath='{.items[0].metadata.uid}' 2>/dev/null || true)"
  check="m=\$(grep -e '$uid' /proc/1/mountinfo | grep -v '${newuid:-none}' | wc -l | tr -d ' ');
d=\$(ls -d /var/lib/kubelet/pods/$uid 2>/dev/null | wc -l | tr -d ' ');
c=\$(find /sys/fs/cgroup -name '*$u*' 2>/dev/null | wc -l | tr -d ' ');
p=\$(grep -l '$u' /proc/[0-9]*/cgroup 2>/dev/null | wc -l | tr -d ' ');
f=\$(grep -la -e '$(idpat "$s1")' -e '$(idpat "$s2")' /proc/[0-9]*/cmdline 2>/dev/null | wc -l | tr -d ' ');
k=\$(grep -la -e '[n]o-such-parked-vm'$pk /proc/[0-9]*/cmdline 2>/dev/null | wc -l | tr -d ' ');
echo \"LOST mounts=\$m poddir=\$d cgroups=\$c procs=\$p vms=\$f parked=\$k\""
  {
    node_sh "$m" "$check"
    if [[ -n "$nitro" ]]; then
      echo "parked IDs read after the creates: ${ids1:-none}"
      echo "parked IDs read just before the delete: ${ids2:-none}"
    fi
  } | ev "$out"
  if [[ "$dry" == 1 ]]; then
    result PASS "$p-lost-worker" "worker $w force-deleted with 2 VMs running left nothing on its machine (dry run)"
  elif ! grep -q 'LOST mounts=0 poddir=0 cgroups=0 procs=0 vms=0 parked=0' "$out"; then
    result FAIL "$p-lost-worker" "left on the machine: $(tr '\n' ' ' < "$out")"
  elif [[ -n "$why" ]]; then
    result NOT-PROVEN "$p-lost-worker" "worker $w force-deleted with 2 VMs running left no mount, pod folder, cgroup, process or VM, but its parked VMs are not proven gone: ${why%; } ($(tr '\n' ' ' < "$out"))"
  else
    result PASS "$p-lost-worker" "worker $w force-deleted with 2 VMs running left nothing on its machine ($(tr '\n' ' ' < "$out"))"
  fi
  wait_until 900 "a new worker on $m Serving" new_on "$m" "$w" || say "lost-worker: no new worker on $m yet"
  drop_made
}

# c_lease <phase> <runtime>: the ownership lease's fence on a VM. The
# worker's sandboxd is stopped (SIGSTOP), so its lease is no longer
# confirmed; the runtime supervisor must freeze its failover.policy=recreate
# VM (cgroup.events frozen 1) by the time the cluster has made it again on
# another worker; once sandboxd runs again (SIGCONT), the old copy must go.
# Not on Nitro: the lease fences only failover.policy=recreate sandboxes,
# and Nitro refuses those (c_recreate_refused), so nothing there to test;
# an INFO line says why.
c_lease() {
  local p="$1" rt="$2" w m sid frz t0 gone
  if [[ "$rt" == firecracker-nitro ]]; then
    result INFO "$p-lease" "does not apply: the ownership lease fences only failover.policy=recreate sandboxes, and Nitro refuses those ($p-recreate-refused), because the runtime supervisor cannot stop a Nitro VM's CPUs"
    return 0
  fi
  w="$(first_worker)" || { result FAIL "$p-lease" "no Serving worker"; return 0; }
  m="$(machine_of "$w")"
  sid="$(pin_to "$w" create "$(vm "$rt" '"failover":{"policy":"recreate"}')")"; made "$sid"
  [[ -n "$sid" ]] || { result FAIL "$p-lease" "no sandbox"; return 0; }
  # The sandboxd daemon only. In single mode the pod shares one process
  # list, and more than the daemon is named sandboxd there: the egress
  # gateway (/usr/local/bin/sandboxd egress-gateway) and the daemon's own
  # children (the full path and a flag, such as the WASM workers) run the
  # same binary. The agent starts the daemon with `exec sandboxd`, so only its
  # whole command line is exactly sandboxd (-fx).
  k -n "$workers" exec "$w" -c agent -- sh -c 'pkill -STOP -fx sandboxd; true' >/dev/null
  echo "$w" > "$sd/check-stopped-agent"
  t0=$(now)
  if wait_until 600 "$sid made again on another worker" moved_and_answers "$sid" "$w"; then
    frz="$(node_sh "$m" "for f in \$(grep -la -- '$(idpat "$sid")' /proc/[0-9]*/cmdline 2>/dev/null); do d=\${f%/cmdline}; g=\$(sed -n 's/^0:://p' \$d/cgroup); echo \"VM pid \${d#/proc/} frozen=\$(sed -n 's/^frozen //p' /sys/fs/cgroup\$g/cgroup.events)\"; done")"
    echo "$frz" | ev "$sd/evidence/$p-lease.txt"
    if [[ "$dry" == 1 ]] || grep -q 'frozen=1' <<<"$frz"; then
      result PASS "$p-lease-fence" "$sid made again on $(owner "$sid") $(( $(now) - t0 ))s after $w's sandboxd daemon stopped; the old copy is frozen ($(tr '\n' ' ' <<<"$frz"))"
    elif [[ -z "$frz" ]]; then result NOT-PROVEN "$p-lease-fence" "no process of the old copy left to read on $m"
    else result FAIL "$p-lease-fence" "the old copy runs on beside the new one: $(tr '\n' ' ' <<<"$frz")"; fi
  else result FAIL "$p-lease-fence" "$sid not made again elsewhere within 600 s"; fi
  # The kubelet may restart a stopped agent (its liveness probe); a restart
  # changes what the fence saw, so it is written down.
  result INFO "$p-lease-agent" "$w's containers while its sandboxd daemon was stopped: $(restarts "$w" 2>/dev/null || echo unknown)"
  continue_agent
  gone=0
  if [[ "$dry" == 1 ]]; then gone=1; else
    for _ in $(seq 1 24); do
      [[ -z "$(node_sh "$m" "grep -la -- '$(idpat "$sid")' /proc/[0-9]*/cmdline 2>/dev/null")" ]] && { gone=1; break; }
      sleep 5
    done
  fi
  if [[ "$gone" == 1 ]]; then result PASS "$p-lease-cleanup" "once $w's sandboxd daemon ran again, the old copy of $sid was gone from $m"
  else result FAIL "$p-lease-cleanup" "the old copy of $sid still runs on $m 120 s after $w's sandboxd daemon ran again"; fi
  drop_made
}
# continue_agent: SIGCONT to the sandboxd daemon c_lease stopped, if any
# (also from the check's exit handler). The same -fx match as the stop.
continue_agent() {
  [[ -s "$sd/check-stopped-agent" ]] || return 0
  local w
  w="$(cat "$sd/check-stopped-agent")"
  k -n "$workers" exec "$w" -c agent -- sh -c 'pkill -CONT -fx sandboxd; true' >/dev/null || true
  : > "$sd/check-stopped-agent"
}

# --- features ---------------------------------------------------------------
# f_runtimes <phase> <runtime> <snapshots> <pause> <moves> <warm> [confidential]:
# GET /v1/runtimes says what the runtime table says, and the runtime is
# available.
f_runtimes() {
  local p="$1" rt="$2" got want
  want="true $3 $4 $5 $6${7:+ $7}"
  got="$(body_of "$(api GET /v1/runtimes)" | jq -r --arg rt "$rt" --arg conf "${7:-}" \
    '.runtimes[]? | select(.name == $rt) | "\(.available) \(.features.snapshots) \(.features.pause) \(.features.moves) \(.features.warm_pool)" + (if $conf != "" then " \(.features.confidential)" else "" end)' 2>/dev/null || true)"
  wants "$p-runtimes-table" "$got" "$want" "GET /v1/runtimes for $rt (available snapshots pause moves warm_pool${7:+ confidential})"
}

# f_kvm_snapshot: a KVM VM with a file saved as a snapshot; a new VM from
# that snapshot has the file.
f_kvm_snapshot() {
  local s out img t
  s="$(create "$(vm firecracker)")"; made "$s"
  sh_in "$s" 'echo m2e-snapshot > /root/marker && sync' >/dev/null || true
  out="$(api POST "/v1/sandboxes/$s/snapshot" '{"name":"m2e-snap"}')"
  img="$(body_of "$out" | jq -r '.image // .snapshot.image // ""' 2>/dev/null || true)"
  echo "$(code_of "$out") $(body_of "$out" | masked | head -c 300)" | ev "$sd/evidence/kvm-snapshot.txt"
  if [[ "$dry" != 1 && -z "$img" ]]; then result FAIL kvm-snapshot "the snapshot gave no image: $(tr '\n' ' ' < "$sd/evidence/kvm-snapshot.txt")"; drop_made; return 0; fi
  t="$(create "{\"runtime\":\"firecracker\",\"image\":\"${img:-dry-snapshot}\",\"cpu\":1,\"memory_mb\":512}")"; made "$t"
  wants kvm-snapshot "$(sh_in "$t" 'cat /root/marker' | tr -d '\n')" m2e-snapshot "a VM from snapshot ${img:-dry} has the file"
  drop_made
}

# is_stopped <id>: the sandbox's status is stopped (or paused).
is_stopped() { [[ "$(status_of "$1")" =~ ^(stopped|paused)$ ]]; }

# f_stop_start <phase> <runtime> <memory: kept|lost>: a stop, a pause of
# M2E_PAUSE_S seconds (20), and a start. Both calls must answer 2xx and the
# sandbox must be stopped between them: a stop that is refused or does
# nothing never passes. KVM keeps memory (the pause the runtime table
# promises): the same boot ID, and a counter (start_counter) that went on
# from where it was but missed the pause (it grew by less than the time that
# passed); with no counter running, NOT-PROVEN and why. Nitro boots again
# from the kept disk: the file is there, a new boot ID.
f_stop_start() {
  local p="$1" rt="$2" s c0 c1 b0 b1 f t0 t1 sc stc st pause="${M2E_PAUSE_S:-20}" evf="$sd/evidence/$1-stop-start.txt" ok=1 nocount=""
  s="$(create "$(vm "$rt")")"; made "$s"
  sh_in "$s" 'echo m2e-disk > /root/marker && sync' >/dev/null || true
  if [[ "$3" == kept ]]; then start_counter "$s" || nocount="$counter_why"; fi
  [[ "$dry" == 1 ]] || sleep 10
  c0="$(count_of "$s" || true)"; b0="$(boot_id "$s")"; t0=$(now)
  sc="$(code_of "$(api POST "/v1/sandboxes/$s/stop")")"
  [[ "$dry" == 1 ]] || wait_until 120 "$s stopped" is_stopped "$s" || true
  st="$(status_of "$s")"
  [[ "$dry" == 1 ]] || sleep "$pause"
  stc="$(code_of "$(api POST "/v1/sandboxes/$s/start")")"
  [[ "$dry" == 1 ]] || wait_until 120 "$s answers after its start" answers "$s" || true
  c1="$(count_of "$s" || true)"; b1="$(boot_id "$s")"; f="$(sh_in "$s" 'cat /root/marker' | tr -d '\n')"
  # A count that has not moved since the stop is a counter slow to run
  # again, or one that died: read it once more 2 s later before judging.
  if [[ "$3" == kept && "$dry" != 1 && "${c0:-x}" =~ ^[0-9]+$ && "$c1" == "$c0" ]]; then
    sleep 2
    c1="$(count_of "$s" || true)"
  fi
  t1=$(now)
  echo "stop $sc; status after it ${st:-none}; start $stc; counter $c0 -> $c1 over $((t1 - t0))s (pause ${pause}s)${nocount:+, none started: $nocount}; boot $b0 -> $b1; file $f" | ev "$evf"
  [[ "$sc" =~ ^2 && "$stc" =~ ^2 && "$st" =~ ^(stopped|paused)$ ]] || ok=0
  if [[ "$3" == kept ]]; then
    [[ -n "$b0" && "$b0" == "$b1" && "${c0:-x}" =~ ^[0-9]+$ && "${c1:-x}" =~ ^[0-9]+$ ]] || ok=0
    # On from where it was (not reset) and still counting (a counter that
    # died in the stop stays where it was), and short of the time that
    # passed by at least half the pause (it did not count while stopped).
    [[ "$ok" == 1 ]] && (( c1 > c0 && c1 - c0 <= t1 - t0 - pause / 2 )) || ok=0
    if [[ "$dry" == 1 || "$ok" == 1 ]]; then
      result PASS "$p-pause-resume" "stop/start kept the memory: counter $c0 -> $c1 over $((t1 - t0))s with a ${pause}s pause, same boot ID"
    elif [[ -n "$nocount" && "$sc" =~ ^2 && "$stc" =~ ^2 && "$st" =~ ^(stopped|paused)$ && -n "$b0" && "$b0" == "$b1" ]]; then
      result NOT-PROVEN "$p-pause-resume" "stop/start answered 2xx and kept the boot ID, but no counter ran, so the memory is not proven: $(cat "$evf")"
    else result FAIL "$p-pause-resume" "$(cat "$evf")"; fi
  else
    [[ "$f" == m2e-disk && -n "$b1" && "$b1" != "$b0" ]] || ok=0
    if [[ "$dry" == 1 || "$ok" == 1 ]]; then
      result PASS "$p-stop-start-disk" "stop/start booted again from the kept disk: the file is there, a new boot ID"
    else result FAIL "$p-stop-start-disk" "$(cat "$evf")"; fi
  fi
  drop_made
}

# --- /dev/shm in the guest --------------------------------------------------
# Every Firecracker guest has POSIX shared memory as a container has it:
# toolboxd-init.sh mounts it in a KVM and a Nitro direct guest (#1661),
# aerolvm-guest-init in a confidential one (#1664). Python's
# multiprocessing, Chromium and PostgreSQL fail without /dev/shm. A guest
# answers one line, "shm:<lines>:<type>:<options>:<write>:<mqueue>": how
# many /dev/shm lines /proc/mounts has, the first one's type and options,
# 1 when a write to /dev/shm reads back, and 1 when /dev/mqueue is an
# mqueue mount (POSIX message queues). devshm_probe asks it in a VM the
# host can exec into; conf_program asks it in a sealed one, where no exec
# runs.
# shellcheck disable=SC2016 # the guest's shell expands it, not this one
devshm_probe='l=$(grep "^[^ ]* /dev/shm " /proc/mounts); n=$(printf "%s" "$l" | grep -c .); w=0; echo m2e > /dev/shm/m2e-probe 2>/dev/null && [ "$(cat /dev/shm/m2e-probe 2>/dev/null)" = m2e ] && w=1; rm -f /dev/shm/m2e-probe; q=0; grep -qs "^[^ ]* /dev/mqueue mqueue " /proc/mounts && q=1; set -- $l; echo "shm:$n:${3:-none}:${4:-none}:$w:$q"'

# devshm_why <answer>: what is wrong with a guest's answer, against what
# both inits mount (one tmpfs with nosuid, nodev, noexec and the 64 MiB
# cap, size=65536k, as containerd's default spec and Docker give a
# container); empty when nothing is.
devshm_why() {
  local n ty op w q o miss="" why=""
  IFS=: read -r _ n ty op w q <<<"$1"
  if [[ "$n" == 0 ]]; then why="no /dev/shm in /proc/mounts; "
  else
    [[ "$n" == 1 ]] || why+="$n /dev/shm lines in /proc/mounts, want 1; "
    [[ "$ty" == tmpfs ]] || why+="type $ty, want tmpfs; "
    for o in nosuid nodev noexec size=65536k; do [[ ",$op," == *",$o,"* ]] || miss+="${miss:+,}$o"; done
    [[ -z "$miss" ]] || why+="options $op lack $miss; "
  fi
  [[ "$w" == 1 ]] || why+="a write to /dev/shm did not read back; "
  [[ "$q" == 1 ]] || why+="no mqueue mount on /dev/mqueue; "
  echo "${why%; }"
}

# devshm_result <item> <answer> <what>: PASS when the answer is what the
# init mounts; FAIL when it is not; NOT-PROVEN when the guest gave none.
devshm_result() {
  local why
  echo "$1 $3: ${2:-no answer}" | ev_add "$sd/evidence/devshm.txt"
  if [[ "$dry" == 1 ]]; then
    result PASS "$1" "$3: dry run (want one /dev/shm, a tmpfs with nosuid,nodev,noexec,size=65536k, a write that reads back, and an mqueue mount on /dev/mqueue)"
    return 0
  fi
  if [[ "$2" != shm:* ]]; then result NOT-PROVEN "$1" "$3: the guest gave no answer${2:+ ($2)}"; return 0; fi
  why="$(devshm_why "$2")"
  if [[ -z "$why" ]]; then result PASS "$1" "$3: one /dev/shm, a tmpfs with nosuid,nodev,noexec,size=65536k; a write read back; mqueue on /dev/mqueue ($2)"
  else result FAIL "$1" "$3: $why ($2)"; fi
}

# f_devshm <phase> <runtime>: a VM of the runtime answers devshm_probe.
f_devshm() {
  local s
  s="$(create "$(vm "$2")")"; made "$s"
  devshm_result "$1-devshm" "$(sh_in "$s" "$devshm_probe" | tr -d '\n')" "a $2 VM ${s:-(none made)}"
  drop_made
}

# refused <item> <want codes> <method> <path> [body] [message part]: the
# call is refused cleanly: an HTTP code in <want codes> (space-separated)
# and a JSON error, which must hold <message part> when one is given (a
# 409 is also "sandbox not running": the code alone does not say why).
refused() {
  local item="$1" codes="$2" want="${6:-}" out code msg
  out="$(api "$3" "$4" "${5:-}")"
  code="$(code_of "$out")"
  # The whole message is matched; only what the line shows is cut. A cut
  # first hid the product's reason past it (run m2e-1208a's
  # nitro-recreate-refused). The phrases are the product's own words
  # (TestM2EKSKitPhrasesAreTheProducts).
  msg="$(body_of "$out" | jq -r '.error // .message // .code // empty' 2>/dev/null || true)"
  if [[ "$dry" == 1 ]] || { [[ " $codes " == *" $code "* ]] && [[ -n "$msg" ]] && [[ -z "$want" || "$msg" == *"$want"* ]]; }; then
    result PASS "$item" "refused with $code: $(masked <<<"$msg" | head -c 200)"
  else result FAIL "$item" "want one of $codes with an error${want:+ saying \"$want\"}, got $code: $(body_of "$out" | masked | head -c 200)"; fi
}

# f_nitro_refusals: what a Nitro VM cannot do is refused cleanly, before any
# work: a snapshot, memory under 256 MiB, an odd memory size; and past the
# 5-per-vCPU budget of one worker, a capacity refusal, with the VMs before
# it still answering.
f_nitro_refusals() {
  local s w ids=() sid got code out p2
  s="$(create "$(vm firecracker-nitro)")"; made "$s"
  refused nitro-no-snapshot "400 409 422 501" POST "/v1/sandboxes/$s/snapshot" '{"name":"m2e-nitro-snap"}' "runtime not yet implemented on this build"
  refused nitro-min-memory "400 422" POST /v1/sandboxes "{\"runtime\":\"firecracker-nitro\",\"image\":\"$VM_IMAGE\",\"cpu\":1,\"memory_mb\":128}" "needs memory_mb to be an even number, at least"
  refused nitro-odd-memory "400 422" POST /v1/sandboxes "{\"runtime\":\"firecracker-nitro\",\"image\":\"$VM_IMAGE\",\"cpu\":1,\"memory_mb\":513}" "needs memory_mb to be an even number, at least"
  drop_made
  # The cap: one worker open; 1-vCPU VMs of 256 MiB until a refusal. The
  # budget is 5 VMs per vCPU of the machine (20 on 4 vCPUs); the memory
  # pool may refuse first, which is a capacity refusal too.
  w="$(first_worker)" || { result FAIL nitro-cap "no Serving worker"; return 0; }
  got=""
  for p2 in $(worker_pods); do [[ "$p2" == "$w" ]] || api_cordon "$p2"; done
  for _ in $(seq 1 "${M2E_CAP_TRIES:-24}"); do
    out="$(api POST /v1/sandboxes "{\"runtime\":\"firecracker-nitro\",\"image\":\"$VM_IMAGE\",\"cpu\":1,\"memory_mb\":256}")"
    code="$(code_of "$out")"
    sid="$(body_of "$out" | jq -r '.id // ""' 2>/dev/null || true)"
    if [[ -n "$sid" ]]; then made "$sid"; ids+=("$sid"); fi
    if [[ "$dry" == 1 ]]; then got="dry"; break; fi
    if [[ ! "$code" =~ ^2 ]]; then got="$code $(body_of "$out" | jq -r '.error // empty' 2>/dev/null | masked | head -c 160)"; break; fi
  done
  for p2 in $(worker_pods); do [[ "$p2" == "$w" ]] || api_uncordon "$p2"; done
  local alive=0
  for sid in "${ids[@]+"${ids[@]}"}"; do answers "$sid" && alive=$((alive + 1)); done
  if [[ "$dry" == 1 ]] || [[ "$got" =~ ^(429|503|507) && "$alive" == "${#ids[@]}" && "${#ids[@]}" -ge 4 ]]; then
    result PASS nitro-cap "on $w: ${#ids[@]} VMs, then refused ($got); all ${#ids[@]} still answer"
  elif [[ -z "$got" ]]; then result NOT-PROVEN nitro-cap "no refusal in ${M2E_CAP_TRIES:-24} creates on $w (a bigger machine than the cap assumes?)"
  else result FAIL nitro-cap "after ${#ids[@]} VMs: $got; $alive of ${#ids[@]} answer"; fi
  drop_made
}

# --- confidential (M3) -------------------------------------------------------
# conf_info: GET /v1/confidential says a create can be placed, with the
# sealed profile, and names the run's env key.
conf_info() {
  local body
  body="$(body_of "$(api GET /v1/confidential)")"
  echo "$body" | ev "$sd/evidence/conf-info.json"
  if [[ "$dry" == 1 ]] || [[ "$(jq -r '.available' <<<"$body" 2>/dev/null)" == true ]] &&
     jq -e '.profiles | index("sealed")' <<<"$body" >/dev/null 2>&1; then
    result PASS conf-info "GET /v1/confidential: available, profiles $(jq -c '.profiles' <<<"$body" 2>/dev/null)"
  else result FAIL conf-info "GET /v1/confidential: $(masked <<<"$body" | head -c 300)"; fi
}

# conf_proof: M3 on the EKS Nitro pool: the sealed profile with the run's
# KMS keys (kms.env, spb_kms_aws.py --keys disk-env). The role tag kms (the
# one the run's role trusts: sub operator:role:kms) is allow-listed
# first, and the cluster's issuer documents are published again
# (publish_issuer: once servers sign at cluster version 25 or later and
# the JWKS has held still), so STS can check the guests' tokens. Then the
# sealed pool's own walls from inside a sealed sandbox (conf_wall: aerolvm
# k8s verify --sealed-probe), and two sandboxes:
#   A, made with the aerolvm CLI as a customer would (--confidential=sealed,
#     --sealed-env, --env-key-file, --role-tag, --aws-role-arn): it runs,
#     its audit log has a verified guest_attestation and a token released
#     to it (identity.token_issued, release=attested), and an exec into it
#     is refused (sealed: the host runs nothing in it);
#   E, made through the API with a box sealed as the SDKs seal it
#     (../m2/envbox-seal.go, pkg/envbox) and a program (python3, by digest)
#     that PUTs the SHA-256 of its sealed M2E_CANARY, its boot ID, a
#     first-boot marker from its disk and its /dev/shm (conf_program), to a
#     presigned link that is itself in the sealed env (a link is too long
#     for the 768-byte command): the env reached the program and nothing
#     else; the canary never leaves this machine but sealed. The link is
#     tried from this machine first, as the program sends its PUT
#     (link_works): a link S3 refuses fails in seconds, not after the
#     program's six minutes of tries.
# E then stops and starts (its disk key wrapped by the run's KMS key and
# unwrapped again: a cold start mounts the old disk, and the program PUTs a
# new boot ID with the first boot's marker; a fresh disk would send its own
# new boot ID), and E's worker is drained: E moves by its disk to another
# Nitro worker, is attested and released there, and PUTs again. The canary
# file goes on every way out: here after a return, and in check_exit
# (m2-eks.sh) after an error, since the steps run with errexit on, called
# plainly ("f || ..." would turn errexit off inside f).
conf_proof() {
  conf_proof_steps
  rm -f "$sd/kms/canary"
}

# conf_wall_rule is verify's line for the sealed probe (cmd/aerolvm
# k8sSealedRuleName; TestM2EKSConfWallReadsVerifysLine keeps the two the
# same).
conf_wall_rule="a sealed firecracker-nitro sandbox cannot reach the worker, another pod or the Kubernetes API"

# conf_wall <role ARN>: the sealed pool's own walls, from inside a sealed
# sandbox (aerolvm k8s verify --sealed-probe). verify-conf probes from
# gVisor only, as the host runs no command in a sealed sandbox; here the
# sandbox's own program is the probe: the run's aerolvm-netprobe image
# (build-job.yaml), by its digest, with the run's KMS role (the role tag kms
# is allow-listed and the issuer published first, by conf_proof). The
# worker pulls the image from the run's private ECR with the run's ECR
# login, which verify puts in the create (--sealed-probe-registry-auth-file,
# a 0600 file, gone once verify is done). The probe tries the worker,
# another pod, the Kubernetes API and cloud metadata, and answers through
# the toolbox port proxy with an attestation document verify checks itself.
# Only verify's sealed line is read: PASS is a pass, a skip ("not proven")
# is NOT-PROVEN, a FAIL is a FAIL; verify exits 1 on any failed rule, which
# ends nothing here. verify deletes its sandbox; the kit deletes it again
# (drop_made) by the ID verify's line names, or, when verify printed no
# line, by the ID of its stderr note, both read before the mask. Expect NOT-PROVEN
# today: a server before #1704 does not push a Firecracker sandbox's exposed
# ports to its agent ("403 port not exposed"), and this run's KMS guest is
# behind the egress gateway. verify reads the gateway's own refusals on DNS
# and 80/443 (its canaries, and a step past the connection), and counts
# its refusals at once (another pod's ports) only with the gateway's own
# record of each in the probe sandbox's audit (egress attribution, on by
# default); a refusal with no record stays NOT-PROVEN.
conf_wall() {
  local img out auth raw line res rawdetail detail sid
  out="$sd/evidence/conf-wall.json"
  # verify's output before the mask, which would turn a run of 12 digits
  # in the sandbox's ID into <account>: the backstop's ID comes from it.
  # Readable by this user only, outside evidence/, and gone once read
  # (on_exit removes it, and the ECR login, if the run stops here).
  raw="$sd/conf-wall.raw.json"
  local cli_raw_err="$sd/conf-wall.raw.err"
  if ! img="$(probe_image)"; then
    result FAIL conf-wall "no aerolvm-netprobe image tagged ${T1:-} in the run's ECR (build-job.yaml builds it)"
    return 0
  fi
  auth="$sd/ecr-auth.json"
  if ! ecr_auth_file "$auth"; then
    rm -f "$auth"
    result FAIL conf-wall "no ECR login for the probe image (aws ecr get-login-password failed)"
    return 0
  fi
  (umask 077 && : > "$raw" && : > "$cli_raw_err")
  KUBECONFIG="$sd/kubeconfig" cli k8s verify --namespace "$ns" --worker-namespace "$workers" --release "$release" --cluster "$cname" \
    --skip-signatures --probe-runtimes gvisor --probe-image "$ALPINE" \
    --sealed-probe --sealed-probe-image "$img" --sealed-probe-registry-auth-file "$auth" \
    --role-tag kms --aws-role-arn "$1" --json > "$raw" || true
  rm -f "$auth"
  masked < "$raw" > "$out" || true
  line="$(jq -c --arg n "$conf_wall_rule" '[.checks[]? | select(.name == $n)] | first // empty' "$raw" 2>/dev/null || true)"
  res="$(jq -r '.result // empty' <<<"$line" 2>/dev/null || true)"
  # Each pipe ends in || true: pipefail is on, and head closing the pipe on
  # a long line, or no stderr file (verify wrote nothing to it), would
  # otherwise end the whole proof here.
  rawdetail="$(jq -r '.detail // empty' <<<"$line" 2>/dev/null || true)"
  detail="$(masked <<<"$rawdetail" | head -c 600 || true)"
  sid="$(sed -n 's/^the probe sandbox \([^ ,]*\),.*/\1/p' <<<"$rawdetail")"
  [[ -n "$sid" ]] || sid="$(sed -n 's/.*aerolvm: sealed probe: sandbox \([^ ]*\) made.*/\1/p' "$cli_raw_err" 2>/dev/null | tail -n 1 || true)"
  rm -f "$raw" "$cli_raw_err"
  made "$sid"
  case "$res" in
    pass) result PASS conf-wall "$detail" ;;
    skip) result NOT-PROVEN conf-wall "$detail" ;;
    fail) result FAIL conf-wall "$detail" ;;
    *) result FAIL conf-wall "verify printed no line for the sealed probe (evidence/conf-wall.json; its errors in evidence/cli.err)" ;;
  esac
  drop_made
}
# probe_image: the run's aerolvm-netprobe image, named by its digest (a
# confidential create takes only that), from the run's ECR.
probe_image() {
  local reg dg
  reg="$(tfout ecr_registry)"
  if [[ "$dry" == 1 ]]; then echo "$reg/aerolvm-netprobe@sha256:$(printf '%064d' 0)"; return 0; fi
  dg="$(aws ecr describe-images --region "$(tfout region)" --repository-name "$name/aerolvm-netprobe" \
    --image-ids imageTag="${T1:-}" --query 'imageDetails[0].imageDigest' --output text 2>/dev/null || true)"
  [[ "$dg" =~ ^sha256:[0-9a-f]{64}$ ]] || return 1
  echo "$reg/aerolvm-netprobe@$dg"
}
# ecr_auth_file <file>: the run's ECR login as verify's
# --sealed-probe-registry-auth-file takes it ({"server", "username",
# "password"}), readable by this user only. The password reaches jq through
# its environment, never a command line, and is never printed.
ecr_auth_file() {
  local reg
  reg="$(tfout ecr_registry)"
  (
    umask 077
    if [[ "$dry" == 1 ]]; then
      jq -n --arg s "${reg%%/*}" '{server: $s, username: "AWS", password: "dry-run"}' > "$1"
      exit 0
    fi
    M2E_ECR_PASS="$(aws ecr get-login-password --region "$(tfout region)" 2>/dev/null)" || exit 1
    [[ -n "$M2E_ECR_PASS" ]] || exit 1
    export M2E_ECR_PASS
    jq -n --arg s "${reg%%/*}" '{server: $s, username: "AWS", password: env.M2E_ECR_PASS}' > "$1"
  )
}
conf_proof_steps() {
  local role envk pub owner img dig canary put box aid eid out w m dst want key bucket
  role="$(kms_env ROLE_ARN)"; envk="$(kms_env ENV_KEY_ARN)"; pub="$(kms_env ENV_PUBLIC_KEY)"
  bucket="aerol-itest-issuer-$name"; key="m2e/canary-$(date +%s)"
  out="$(api PUT /v1/identity/roles/kms '{"min_role":"admin"}')"
  [[ "$dry" == 1 || "$(code_of "$out")" == 200 ]] || { result FAIL conf-role-tag "PUT /v1/identity/roles/kms: $(code_of "$out")"; return 0; }
  if publish_issuer; then
    result PASS conf-issuer "the issuer documents published again: servers sign at cluster version 25+ (evidence/issuer-signing.json) and the JWKS held still for 35 s"
  else result FAIL conf-issuer "the issuer documents did not publish again (above): STS could not check a guest's token"; return 0; fi
  # The sealed pool's own walls, from inside (verify --sealed-probe): its
  # guest gets its token as A's and E's do, so after the role tag and the
  # issuer.
  conf_wall "$role"
  owner="$(body_of "$(api GET /v1/confidential)" | jq -r '.owner // ""' 2>/dev/null || true)"
  img="$(pinned_image)" || { result FAIL conf-image "could not read python:3.12-alpine's digest on ECR Public"; return 0; }
  dig="${img##*@}"
  ( umask 077; printf '%s\n' "$pub" > "$sd/kms/env-key.txt"; head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$sd/kms/canary" )
  canary="$(cat "$sd/kms/canary")"
  want="$(printf '%s' "$canary" | sha256_hex)"

  # A: the CLI. The sealed value comes from this shell's env (K alone), so
  # it is on no command line.
  out="$(M2E_CANARY_A="$canary" cli create --name "m2e-conf-a-$(date +%s)" --image "$img" --cpu 1 --memory-mb 512 \
    --confidential=sealed --sealed-env M2E_CANARY_A --env-key-file "$sd/kms/env-key.txt" \
    --role-tag kms --aws-role-arn "$role" --json)" || true
  aid="$(jq -r '.id // ""' <<<"$out" 2>/dev/null || true)"; [[ "$dry" != 1 ]] || aid=dry-conf-a; made "$aid"
  if [[ "$dry" == 1 || -n "$aid" ]]; then
    result PASS conf-create-cli "aerolvm create --confidential=sealed --sealed-env: $aid ($(jq -c '.confidential // {}' <<<"$out" 2>/dev/null))"
    audited conf-attest-release "$aid" 1
    refused conf-no-exec "403 409" POST "/v1/sandboxes/$aid/toolbox/process/execute" '{"command":"true"}' "profile is sealed"
  else result FAIL conf-create-cli "$(masked <<<"$out" | head -c 200) $(tail -2 "$sd/evidence/cli.err" 2>/dev/null | tr '\n' ' ')"; fi

  # E: the API, a box sealed as the SDKs seal it, and a program. The canary
  # and the link reach jq through its environment, never its command line.
  put="$(presign_put "$bucket" "$key")" || { result FAIL conf-sealed-env "no presigned PUT link (above)"; drop_made; return 0; }
  if ! link_works "$put" "$bucket" "$key"; then
    result FAIL conf-sealed-env "the presigned PUT link takes no PUT as the program sends it: $(tail -n 1 "$sd/evidence/conf-link.txt" 2>/dev/null)"
    drop_made; return 0
  fi
  local cmd r0 r1 r2 boot0 boot1 sc stc st
  cmd="$(jq -cn --arg p "$(conf_program)" '["python3","-c",$p]')"
  box="$(M2E_C="$canary" M2E_U="$put" jq -cn '{M2E_CANARY: env.M2E_C, M2E_PUT: env.M2E_U}' |
    seal_env "$pub" "$envk" "$dig" "$owner" "$cmd")" ||
    { result FAIL conf-sealed-env "envbox-seal failed"; drop_made; return 0; }
  w="$(first_worker)" || { result FAIL conf-sealed-env "no Serving worker"; drop_made; return 0; }
  eid="$(pin_to "$w" create "$(jq -cn --arg i "$img" --arg b "$box" --arg r "$role" --argjson c "$cmd" \
    '{runtime: "firecracker-nitro", image: $i, cpu: 1, memory_mb: 512, container_command: $c,
      confidential: {profile: "sealed", sealed_env: $b}, identity: {role_tag: "kms", aws_role_arn: $r}}')")"
  made "$eid"
  [[ "$dry" == 1 || -n "$eid" ]] || { result FAIL conf-sealed-env "the create gave no sandbox (see evidence/creates.log)"; drop_made; return 0; }
  # The first boot: the right SHA-256, and the marker it wrote is its own
  # boot ID (a fresh disk). It also sent what its /dev/shm is.
  rm -f "$sd/conf-shm.txt"
  r0="$(canary_put "$bucket" "$key" "$want" "")"
  boot0="${r0%% *}"
  wants conf-sealed-env "$([[ -n "$r0" && "${r0#* }" == "$boot0" ]] && echo yes || echo "${r0:+no}")" yes \
    "the program in $eid read its sealed env, sent its SHA-256 and marked its new disk (boot ${boot0:-none})"
  devshm_result conf-devshm "$(cat "$sd/conf-shm.txt" 2>/dev/null || true)" "the sealed program in ${eid:-(none made)}"
  audited conf-sealed-env-release "$eid" 1

  # Stop and start, as f_stop_start does them: both 2xx, and stopped in
  # between. KMS unwraps the disk key again, and the program runs again on
  # the same disk: a new boot ID, the first boot's marker.
  sc="$(code_of "$(api POST "/v1/sandboxes/$eid/stop")")"
  [[ "$dry" == 1 ]] || wait_until 300 "$eid stopped" is_stopped "$eid" || true
  st="$(status_of "$eid")"
  stc="$(code_of "$(api POST "/v1/sandboxes/$eid/start")")"
  echo "stop $sc; status after it ${st:-none}; start $stc" | ev "$sd/evidence/conf-stop-start.txt"
  if [[ "$dry" == 1 ]] || [[ "$sc" =~ ^2 && "$st" =~ ^(stopped|paused)$ && "$stc" =~ ^2 ]]; then
    r1="$(canary_put "$bucket" "$key" "$want" "$boot0")"
    boot1="${r1%% *}"
    disk_kept conf-stop-start "$r1" "$boot0" "after a stop and a start, $eid"
    audited conf-stop-start-release "$eid" 2
  else
    result FAIL conf-stop-start "$eid: the stop answered ${sc:-nothing}, its status then ${st:-none}, the start answered ${stc:-nothing} (want 2xx, stopped, 2xx)"
    result FAIL conf-stop-start-release "$eid: not read, the stop or the start failed"
  fi

  # The move: E's worker drained; E moves by its disk (plan D19): another
  # worker, a new boot, the first boot's marker, and an attestation and a
  # release there.
  m="$(machine_of "$w")"
  switch_machine "$m" conf-move || say "conf-move: the machine did not come back as asked; the move is still judged"
  dst="$(owner "$eid")"
  r2="$(canary_put "$bucket" "$key" "$want" "${boot1:-$boot0}")"
  disk_kept conf-move-disk "$r2" "$boot0" "$eid moved $w -> ${dst:-none}" "$([[ -n "$dst" && "$dst" != "$w" ]] && echo 1 || echo 0)"
  audited_on conf-move-release "$eid" "$dst"
  drop_made
}

# conf_program: the confidential program E runs (python3 -c). On its first
# boot it writes its boot ID to a marker file on its disk and syncs; on
# every boot it PUTs "<SHA-256 of M2E_CANARY> <boot ID> <marker> <shm>" to
# the link in M2E_PUT. A start or a move on the old disk sends the first
# boot's marker; a fresh disk sends its own boot ID. <shm> is the guest's
# /dev/shm answer (devshm_probe's form; no exec runs in a sealed guest). It
# must fit the 768-byte command (models.MaxFirecrackerCommandJSONBytes) as
# JSON, so it is terse.
conf_program() {
  cat <<'PY'
import hashlib,os,time,urllib.request as u
e=os.environ
b=open('/proc/sys/kernel/random/boot_id').read().strip()
f='/root/.m2e-first-boot'
if not os.path.exists(f):
 open(f,'w').write(b);os.sync()
m=[l.split()for l in open('/proc/mounts')]
s=[l[2]+':'+l[3]for l in m if l[1]=='/dev/shm']
p='/dev/shm/m'
try:open(p,'w').write(b);w=open(p).read()==b
except OSError:w=0
h='shm:%d:%s:%d:%d'%(len(s),(s+['none:none'])[0],w,['/dev/mqueue','mqueue']in[l[1:3]for l in m])
d=(hashlib.sha256(e['M2E_CANARY'].encode()).hexdigest()+' '+b+' '+open(f).read()+' '+h).encode()
for i in range(60):
 try:u.urlopen(u.Request(e['M2E_PUT'],d,method='PUT'),timeout=20);break
 except Exception:time.sleep(5)
time.sleep(1e9)
PY
}

# disk_kept <item> <"boot marker"> <first boot> <detail> [other ok 0|1]:
# the program ran again on the first boot's disk (its marker is the first
# boot ID), and the caller's own condition holds (a new owner, for a
# move). A fresh disk or a run that did not happen fails. <"boot marker">
# is canary_put's, which is only ever a boot after the one before it (the
# first boot's for a start, the start's for a move; boot IDs are random
# per boot), so it is never the first boot again: not checked here.
disk_kept() {
  local got="$2" first="$3" boot mk
  boot="${got%% *}"; mk=""
  [[ "$got" == *" "* ]] && mk="${got#* }"
  if [[ "$dry" == 1 ]] || [[ -n "$got" && -n "$first" && "$mk" == "$first" && "${5:-1}" == 1 ]]; then
    result PASS "$1" "$4: boot $first -> $boot on the first boot's disk (its marker)"
  elif [[ -z "$got" ]]; then
    result FAIL "$1" "$4: the program did not run again (no new boot sent with the right SHA-256)"
  else
    result FAIL "$1" "$4: boot $first -> $boot, disk marker ${mk:-none} (the first boot's disk has ${first:-none})${5:+; owner condition ${5}}"
  fi
}

# cli <args>: the aerolvm CLI the preflight built from the build commit
# (local_preflight; nothing is built mid-run), through the run's
# port-forward, with the admin token (never on a command line).
cli() {
  if [[ "$dry" == 1 ]]; then x aerolvm "$@"; echo '{}'; return 0; fi
  [[ -x "$sd/aerolvm" ]] || { echo "cli: no $sd/aerolvm: the preflight builds it before anything is paid for" >&2; return 1; }
  gw_up || true
  if [[ -n "${cli_raw_err:-}" ]]; then
    # A caller that reads an ID from the CLI's stderr (conf_wall) gets it
    # before the mask: the mask can turn a run of 12 digits in an ID into
    # <account>. The evidence copy is masked as ever.
    SB_API_URL="http://127.0.0.1:$gw_lport" SB_PAT_TOKEN="$(cat "$(token_file)")" "$sd/aerolvm" "$@" 2> >(tee -a "$cli_raw_err" | masked >> "$sd/evidence/cli.err")
  else
    SB_API_URL="http://127.0.0.1:$gw_lport" SB_PAT_TOKEN="$(cat "$(token_file)")" "$sd/aerolvm" "$@" 2> >(masked >> "$sd/evidence/cli.err")
  fi
}
# seal_env <public key> <key ARN> <image digest> <owner> <command JSON>:
# the env on stdin sealed as the SDKs seal it (pkg/envbox), for the sealed
# profile, by the envbox-seal the preflight built and tried (seal_with,
# the same flags). Nothing is built mid-run.
seal_env() {
  if [[ "$dry" == 1 ]]; then cat > /dev/null; x envbox-seal "$@" < /dev/null; echo "ZHJ5LWJveA=="; return 0; fi
  [[ -x "$sd/envbox-seal" ]] || { echo "seal_env: no $sd/envbox-seal: the preflight builds it before anything is paid for" >&2; return 1; }
  seal_with "$sd/envbox-seal" "$@"
}
# seal_with <envbox-seal> <public key> <key ARN> <image digest> <owner>
# <command JSON>: envbox-seal run with conf_proof's flags; the preflight
# seals its test box through it too.
seal_with() { "$1" -public-key "$2" -key-arn "$3" -image "$4" -profile sealed -owner "$5" -command "$6"; }
# envbox_seal_build: ../m2/envbox-seal.go built from the build commit into
# $sd, as the M3 kit and its test build it: the file named, no build tag.
# -tags ignore also turns on the standard library's own //go:build ignore
# generators (make_tables.go and the rest), and the build fails with
# "import cycle not allowed" (run m2e-1208a lost its whole confidential
# proof to it). Only the preflight builds it (local_preflight).
envbox_seal_build() { (cd "$(src_tree)" && go build -o "$sd/envbox-seal" ./integration-tests/k8s/m2/envbox-seal.go); }
# aerolvm_build: the aerolvm CLI from the build commit into $sd, for verify
# and cli. Only the preflight builds it.
aerolvm_build() { (cd "$(src_tree)" && go build -o "$sd/aerolvm" ./cmd/aerolvm); }
# netprobe_build: the probe program conf-wall's image runs
# (cmd/aerolvm-netprobe), from the build commit into $sd, for the
# preflight's run on loopback (pf_netprobe). Only the preflight builds it.
netprobe_build() { (cd "$(src_tree)" && CGO_ENABLED=0 go build -o "$sd/aerolvm-netprobe" ./cmd/aerolvm-netprobe); }
# walcore_build: kvm-n1's page-cache counter (walcore/), from the build
# commit into $sd, for the KVM workers: static linux/amd64, which
# walcore_ship copies into each worker. walcore_host_build: the same
# source for this machine, which the preflight runs on a real file
# (pf_kvm_diag). Only the preflight builds them.
walcore_build() { (cd "$(src_tree)" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o "$sd/walcore" ./integration-tests/k8s/m2-eks/walcore); }
walcore_host_build() { (cd "$(src_tree)" && CGO_ENABLED=0 go build -trimpath -o "$sd/walcore-host" ./integration-tests/k8s/m2-eks/walcore); }
sha256_hex() { if command -v sha256sum >/dev/null 2>&1; then sha256sum | cut -d' ' -f1; else shasum -a 256 | cut -d' ' -f1; fi; }
# pinned_image: python:3.12-alpine on ECR Public, named by its index digest
# (a confidential create takes only an image named by digest).
pinned_image() {
  [[ "$dry" == 1 ]] && { echo "public.ecr.aws/docker/library/python@sha256:$(printf '%064d' 0)"; return 0; }
  local tok dg
  tok="$(curl -fsS -m 30 'https://public.ecr.aws/token/?scope=repository:docker/library/python:pull' | jq -r '.token // empty')"
  dg="$(curl -fsSI -m 30 -H "Authorization: Bearer $tok" \
    -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json' \
    https://public.ecr.aws/v2/docker/library/python/manifests/3.12-alpine | tr -d '\r' | sed -n 's/^[Dd]ocker-[Cc]ontent-[Dd]igest: //p')"
  [[ "$dg" =~ ^sha256:[0-9a-f]{64}$ ]] || return 1
  echo "public.ecr.aws/docker/library/python@$dg"
}
# presign_put <bucket> <key>: a PUT link for 2 hours (boto3; the AWS CLI
# presigns GETs only), for the run's region. It is a bearer link: it goes
# into the sealed env only, never into a log or a command line.
presign_put() {
  [[ "$dry" == 1 ]] && { echo "https://$1.s3.amazonaws.com/$2?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=dry"; return 0; }
  presign_link "$1" "$2"
}
# presign_link <bucket> <key>: presign_put's link, signed with SigV4 as
# ../m2/launch.py signs (s3v4, virtual-host addressing). boto3's default
# for S3 in us-east-1 is still SigV2, whose signature always covers the
# request's Content-Type: a link made without one refuses the PUT Python's
# urllib sends, which has one (application/x-www-form-urlencoded with any
# body), and new buckets may refuse SigV2 outright. boto3 signs offline,
# so the preflight makes one with throwaway keys and checks it is SigV4.
presign_link() {
  "${KIT_PY:-${AEROL_PYTHON:-python3}}" -I -c 'import sys, boto3, botocore.config
s3 = boto3.client("s3", region_name=sys.argv[3], config=botocore.config.Config(signature_version="s3v4", s3={"addressing_style": "virtual"}))
print(s3.generate_presigned_url("put_object", Params={"Bucket": sys.argv[1], "Key": sys.argv[2]}, ExpiresIn=7200))' "$1" "$2" "$REGION"
}
# link_works <link> <bucket> <key>: the presigned PUT link takes a PUT as
# conf_program sends it (Python's urllib, a body and so a Content-Type),
# and what it put reads back from the bucket. Run m2e-1208a's link was
# SigV2: every PUT of the program would have been refused, and the proof
# would have waited out its tries. The link goes on the environment only.
link_works() {
  [[ "$dry" == 1 ]] && return 0
  local probe out got
  probe="m2e-link-check-$(date +%s)"
  out="$(M2E_LINK="$1" M2E_BODY="$probe" python3 -I -c 'import os, urllib.request as u
u.urlopen(u.Request(os.environ["M2E_LINK"], os.environ["M2E_BODY"].encode(), method="PUT"), timeout=30)
print("PUT ok")' 2>&1)" || { printf 'PUT refused: %s\n' "$(tail -n 1 <<<"$out")" | ev "$sd/evidence/conf-link.txt"; return 1; }
  got="$(aws s3 cp --only-show-errors --region "$REGION" "s3://$2/$3" - 2>&1 || true)"
  if [[ "$got" != "$probe" ]]; then
    printf 'PUT ok, but the object read back as: %s\n' "$(masked <<<"$got" | head -c 200)" | ev "$sd/evidence/conf-link.txt"
    return 1
  fi
  echo "PUT ok and read back" | ev "$sd/evidence/conf-link.txt"
}
# canary_put <bucket> <key> <want sha> <old boot>: "<boot ID> <disk marker>"
# as the program sent them with the right SHA-256, once its boot ID is not
# <old boot> (up to 6 minutes); "" if none came. The /dev/shm answer it
# sent with them goes to $sd/conf-shm.txt.
canary_put() {
  [[ "$dry" == 1 ]] && { echo "dry-boot dry-boot"; return 0; }
  local got sha boot mk shm
  for _ in $(seq 1 72); do
    got="$(aws s3 cp --only-show-errors --region "$REGION" "s3://$1/$2" - 2>/dev/null || true)"
    read -r sha boot mk shm <<<"$got"
    if [[ "$sha" == "$3" && -n "$boot" && "$boot" != "$4" ]]; then
      printf '%s\n' "$shm" > "$sd/conf-shm.txt"
      echo "$boot${mk:+ $mk}"; return 0
    fi
    sleep 5
  done
  echo ""
}
# audit_read <id>: the sandbox's whole audit log as one JSON object,
# {"events": [...], "coverage": {...}, "complete": true|false, "why": "..."}:
# every page of GET .../audit (limit=1000, the most a page holds), following
# next_cursor until a page names none, as the SDKs page it. A busy
# sandbox's log runs past any small fixed count (an earlier cap of 20 pages
# left every record after the 20,000th unread, and the check graded on
# that); AUDIT_MAX_PAGES (10,000 pages, ten million records) is only a
# backstop against a server that names a new cursor on every page, so a
# live run cannot hang there with its cluster up; AUDIT_MAX_SECONDS (900)
# bounds the same read in time, as 10,000 pages take about 15 minutes. A
# page holds 100 by default, oldest first, so a later node's records (a
# moved sandbox's) may be on any page. The coverage is the first page's.
# A record that comes back twice (the same record under a new cursor)
# counts once: the records are kept unique by their event ID (a record
# with none, by all its fields), so a copy with a field more or less is
# still the same record.
#
# complete is false, with why, when a page did not come back whole: an
# answer other than 200, a body with no list of records, a next cursor
# already read (a server that would loop), or AUDIT_MAX_PAGES pages read,
# or AUDIT_MAX_SECONDS gone, with the log not yet ended. The read stops there, so the
# records after it were not read, and a check can neither say a record is
# missing nor grade on a part of the log (audit_incomplete). Before, a
# failed page ended the read as if it were the last, and a check could
# FAIL on records it never read.
AUDIT_MAX_PAGES=10000
AUDIT_MAX_SECONDS=900
audit_read() {
  local cur="" out code body err n=0 pages why="" start=$SECONDS
  local -A seen=()
  pages="$(mktemp "$sd/.audit.XXXXXX")"
  while :; do
    out="$(api GET "/v1/sandboxes/$1/audit?limit=1000${cur:+&cursor=$cur}")"
    code="$(code_of "$out")"
    body="$(body_of "$out")"
    n=$((n + 1))
    if [[ "$code" != 200 ]]; then
      err="$(jq -r '.error // empty | tostring | gsub("\\s+"; " ")' <<<"$body" 2>/dev/null | masked | cut -c1-200 || true)"
      why="page $n answered $code${err:+: $err}"
      break
    fi
    if ! jq -e 'type == "object" and ((.events // []) | type == "array")' >/dev/null 2>&1 <<<"$body"; then
      why="page $n answered 200 with no list of records"
      break
    fi
    printf '%s\n' "$body" >> "$pages"
    cur="$(jq -r '.next_cursor // "" | @uri' <<<"$body" 2>/dev/null)" || { why="page $n named a next cursor that could not be read"; break; }
    [[ -n "$cur" ]] || break
    if [[ -n "${seen[$cur]:-}" ]]; then
      why="page $n named a next cursor already read"
      break
    fi
    seen[$cur]=1
    if (( n >= AUDIT_MAX_PAGES )); then
      why="read $n pages and the log had not ended"
      break
    fi
    if (( SECONDS - start >= AUDIT_MAX_SECONDS )); then
      why="read $n pages in $(( SECONDS - start ))s and the log had not ended"
      break
    fi
  done
  jq -sc --arg why "$why" '{events: ([.[].events[]?] | unique_by(if (.event_id // "") != "" then .event_id else tojson end)), coverage: (.[0].coverage // {}), complete: ($why == ""), why: $why}' "$pages" 2>/dev/null ||
    jq -nc --arg why "${why:-the pages could not be read back}" '{events: [], coverage: {}, complete: false, why: $why}'
  rm -f "$pages"
}
# audit_incomplete <item>: reads audit_read's object; prints why the read
# was cut short, and says it in a NOTE, or prints nothing when it read
# every page.
audit_incomplete() {
  local o why
  o="$(cat)"
  [[ "$(jq -r '.complete // false' <<<"$o" 2>/dev/null || true)" == true ]] && return 0
  why="$(jq -r '.why // ""' <<<"$o" 2>/dev/null || true)"
  why="${why:-the read gave no answer}"
  say "NOTE: $1: the audit read was cut short ($why); the records after it were not read"
  echo "$why"
}
# audited <item> <id> <n>: the sandbox's audit log (GET .../audit) has at
# least n verified guest_attestation records and at least n tokens released
# after an attestation (identity.token_issued, release=attested). More is
# normal: the guest's token is refreshed, each time after an attestation.
# A read cut short is NOT-PROVEN, whatever it found: the grade is on the
# whole log or on none of it.
audited() {
  local body att rel short what
  body="$(audit_read "$2")"
  short="$(audit_incomplete "$1" <<<"$body")"
  att="$(jq '[.events[]? | select(.kind == "guest_attestation" and .reason == "verified" and .result == "success")] | length' <<<"$body" 2>/dev/null || echo 0)"
  rel="$(jq '[.events[]? | select(.kind == "identity.token_issued" and ((.reason // "") | split(" ") | index("release=attested")))] | length' <<<"$body" 2>/dev/null || echo 0)"
  what="$2: $att verified attestations, $rel tokens released after one (want at least $3 of each)"
  if [[ "$dry" == 1 ]]; then result PASS "$1" "$what"
  elif [[ -n "$short" ]]; then result NOT-PROVEN "$1" "$what; the audit read was cut short ($short), and the records after it were not read"
  elif [[ "${att:-0}" -ge "$3" && "${rel:-0}" -ge "$3" ]]; then result PASS "$1" "$what"
  else result FAIL "$1" "$what"; fi
}
# audited_on <item> <id> <node>: after a move, the sandbox's audit log has
# at least one verified guest_attestation and at least one token released
# after an attestation that <node>, its new worker, wrote (node_id). A
# node keeps the records it writes, the read asks only live nodes
# (internal/service/secret_audit_query.go), and a move carries none: once
# the drained worker is gone its records are coverage.missing, so the
# earlier ones cannot be counted. The read's coverage goes to evidence.
# A read cut short is NOT-PROVEN, whatever it found. No target (the
# placement named no owner after the move) is a FAIL, cut short or not: no
# record can be the new worker's when there is none, so the unread pages
# cannot hold what the check needs.
audited_on() {
  local body att rel cov short what
  body="$(audit_read "$2")"
  short="$(audit_incomplete "$1" <<<"$body")"
  cov="$(jq -c '.coverage // {}' <<<"$body" 2>/dev/null || echo '{}')"
  echo "$cov" | ev "$sd/evidence/$1-coverage.json"
  att="$(jq --arg n "${3:-}" '[.events[]? | select(.kind == "guest_attestation" and .reason == "verified" and .result == "success" and .node_id == $n)] | length' <<<"$body" 2>/dev/null || echo 0)"
  rel="$(jq --arg n "${3:-}" '[.events[]? | select(.kind == "identity.token_issued" and .node_id == $n and ((.reason // "") | split(" ") | index("release=attested")))] | length' <<<"$body" 2>/dev/null || echo 0)"
  what="$att verified attestations, $rel tokens released after one there (want at least 1 of each; the read's coverage $(masked <<<"$cov"))"
  if [[ "$dry" == 1 ]]; then result PASS "$1" "$2 on the target ${3:-}: $what"
  elif [[ -z "${3:-}" ]]; then result FAIL "$1" "$2 has no target worker (the placement named no owner after the move), so no record can be from one; the read's coverage $(masked <<<"$cov")"
  elif [[ -n "$short" ]]; then result NOT-PROVEN "$1" "$2 on the target $3: $what; the audit read was cut short ($short), and the records after it were not read"
  elif [[ "${att:-0}" -ge 1 && "${rel:-0}" -ge 1 ]]; then result PASS "$1" "$2 on the target $3: $what"
  else result FAIL "$1" "$2 on the target $3: $what"; fi
}
