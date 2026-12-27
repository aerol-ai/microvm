#!/usr/bin/env bash
# edgelab.sh: the edge's DNS and certificate (ER15, docs: kubernetes/
# dns-and-certificates) end to end on a local kind cluster in cluster mode.
# No cloud and no DNS provider: acme-dns, Pebble (the ACME test CA) and a
# CoreDNS that serves the domain's zone run in the cluster, in the edgelab
# namespace.
#
#   AEROL_K8S_MODE=cluster AEROL_KIND_CLUSTER=aerolvm-edgelab AEROL_K8S_EDGE=1 \
#     HELM=<helm 3.8 or later> scripts/k8s-dev.sh
#   KUBECTL_CONTEXT=kind-aerolvm-edgelab HELM=<helm> PROMTOOL=<promtool> \
#     integration-tests/k8s/edgelab.sh <state-dir> setup run
#   integration-tests/k8s/edgelab.sh <state-dir> routing
#   integration-tests/k8s/edgelab.sh <state-dir> teardown
#
# It refuses any kubectl context but a local kind cluster's (kind-<name>,
# listed by kind get clusters), whatever the step: the steps move DNS
# records, stop cert-manager and put a wrong certificate in the edge's
# Secret.
#
# Needs Docker, kind, kubectl, Helm, Go, git, openssl, curl, dig, python3
# and promtool on this machine. No image comes from Docker Hub: acme-dns
# (v2.0.2) and Pebble (v2.10.3) are built here from pinned commits, with
# the aerolvm CLI and the kind node's own kubectl, into one image FROM
# scratch that kind loads; CoreDNS is the image kind already runs. The
# routing checks' fetcher pod runs python from ECR Public, which
# scripts/kind-load-image.sh loads, and their sandbox is alpine from ECR
# Public, as verify's probe sandbox is.
#
# Steps (each prints PASS or FAIL lines into <state-dir>/edgelab.txt):
#   setup     the lab image; edgelab/lab.yaml and edgelab/apps.yaml; an
#             acme-dns account (/register) as the login Secret; the zone:
#             <domain> and *.<domain> at the gateways' Service address,
#             _acme-challenge.<domain> a CNAME to the account's fulldomain;
#             cert-manager checks DNS-01 through edge-dns only; then the
#             chart again (helm upgrade --reuse-values) with edge.acmeDNS
#             (Pebble as the ACME server, its CA as edge.acmeDNS.caBundle),
#             edge.dnsCheck.nameservers = edge-dns, the gateways'
#             Service a LoadBalancer whose address the kit sets to the
#             Service's own (kind has no load balancer), and
#             worker.diskFloorRatio 0 (each older worker is decommissioned
#             so a new one runs with it).
#   run       account: the operator wrote the account Secret from the login.
#             issued: cert-manager got <domain> and *.<domain> from Pebble.
#             served: each gateway serves it, and its
#               aerolvm_edge_cert_not_after_unix is that certificate's.
#             dns-ok: EdgeDNS is True, aerolvm_edge_dns_ok 1, and
#               AerolVMEdgeDNSNotOnEdge does not fire on that series.
#             verify-ok: aerolvm k8s verify passes (its probe sandbox, of
#               public.ecr.aws/docker/library/alpine, too), and says the
#               edge serves the Secret's certificate.
#             gateway-routing (the routing step, #1997): every gateway's
#               sandboxd engaged ingress proxy routing with the edge's
#               aerolvm_route handler and committed it; a sandbox link
#               answers from a pod in the lab namespace at each gateway
#               pod's own address, through that gateway's handler, and no
#               gateway's Caddy config names the sandbox.
#             p2-1: with cert-manager stopped, a certificate whose key is
#               not the Secret's: every gateway refuses it (reload
#               failures rise), keeps serving the one it had, and its
#               metric stays on that one; verify fails "serves another
#               certificate". Then the Secret is put back.
#             dns-wrong: the records moved to 203.0.113.10: EdgeDNS False
#               (WrongAddress), aerolvm_edge_dns_ok 0, the alert fires on
#               that series (promtool), verify fails the DNS rule. Then the
#               records are put back and EdgeDNS is True again.
#   routing   the gateway-routing checks alone, on a cluster k8s-dev.sh
#             made (setup is not needed).
#   teardown  the edgelab namespace and its ClusterRoleBinding, cert-manager
#             as it was (the kind cluster goes with
#             `AEROL_KIND_CLUSTER=aerolvm-edgelab scripts/k8s-dev.sh down`)
#
# Evidence goes to <state-dir>/evidence/: the verify runs' JSON, the
# metrics read, the conditions and the promtool tests.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
L="$HERE/edgelab"
sd="${1:?usage: edgelab.sh <state-dir> <step> [step...]}"; shift
mkdir -p "$sd/evidence"
sd="$(cd "$sd" && pwd)"
ctx="${KUBECTL_CONTEXT:-kind-aerolvm-edgelab}"
kind_cluster="${ctx#kind-}"
if [[ "$ctx" != kind-* ]] || ! kind get clusters 2>/dev/null | grep -qx "$kind_cluster"; then
  echo "edgelab.sh: refusing to run against context \"$ctx\": only a local kind cluster (kind-<name>, listed by kind get clusters)" >&2
  exit 2
fi
# shellcheck source=port-forward.sh
. "$HERE/port-forward.sh"
# Docker's credential helper can hang on the keychain; the lab pulls
# nothing, so an empty config is enough.
export DOCKER_CONFIG="${EDGELAB_DOCKER_CONFIG:-$sd/docker-config}"
mkdir -p "$DOCKER_CONFIG"
HELM="${HELM:-helm}"
PROMTOOL="${PROMTOOL:-promtool}"

ns=aerolvm-system
release=aerolvm
cluster=aerolvm
domain=aerolvm.test
lab=edgelab
wrong_ip=203.0.113.10
acme_dns_commit=4e5a69e5fb742dde4f755b7f56aee2aea76e19bf # v2.0.2
pebble_commit=5caaab384f267491d407b1ecaf2286cb69078fc4   # v2.10.3
pf_port_base="${EDGELAB_PORT_BASE:-17400}"
python_image=public.ecr.aws/docker/library/python:3.12-slim
link_image=public.ecr.aws/docker/library/alpine:3.20

report="$sd/edgelab.txt"
touch "$report"
kc() { command kubectl --context "$ctx" "$@"; }
say() { echo "$*" | tee -a "$report"; }
check() { # name rc detail
  if [[ "$2" == 0 ]]; then say "PASS $1: $3"; else say "FAIL $1: $3"; failed=$((failed + 1)); fi
}
failed=0
pfs=()
stop_pfs() {
  local p
  for p in ${pfs[@]+"${pfs[@]}"}; do pf_stop "$p"; done
  pfs=()
}
# put_back undoes, best effort, what a step left broken: p2-1 sets
# p21_saved (the Secret's certificate, saved) while cert-manager is stopped
# and the Secret holds another certificate; dns-wrong sets zone_moved (the
# challenge CNAME's target) while the records point off the edge. Both
# steps end by calling it; the EXIT trap calls it when a step dies. The
# routing step's sandbox (link_sandbox) goes too.
p21_saved=""
zone_moved=""
link_sandbox=""
put_back() {
  drop_link_sandbox
  if [[ -n "$p21_saved" ]]; then
    printf '{"data":{"tls.crt":"%s"}}' "$(cat "$p21_saved")" > "$sd/putback.json"
    kc -n "$ns" patch secret "$release-edge-tls" --type=merge --patch-file "$sd/putback.json" >/dev/null || true
    kc -n cert-manager scale deploy cert-manager --replicas=1 >/dev/null || true
    rm -f "$sd/putback.json"
    p21_saved=""
  fi
  if [[ -n "$zone_moved" ]]; then
    zone "$(svc_ip "$ns" "$cluster-gateway")" "$zone_moved" || true
    zone_moved=""
  fi
}
trap 'stop_pfs; put_back' EXIT
# forward <var: local port> <n> <namespace> <target> <remote port>:
# a port-forward this kit owns, on pf_port_base + n.
forward() {
  local _var="$1" _port=$((pf_port_base + $2)) _pid
  pf_start _pid "$_port" --context "$ctx" -n "$3" port-forward "$4" "$_port:$5" || return 1
  pfs+=("$_pid")
  printf -v "$_var" '%s' "$_port"
}
# wait_for <seconds> <command...>: until the command succeeds.
wait_for() {
  local end=$((SECONDS + $1))
  shift
  until "$@"; do
    ((SECONDS < end)) || return 1
    sleep 5
  done
}
svc_ip() { kc -n "$1" get svc "$2" -o jsonpath='{.spec.clusterIP}'; }
worker_ns() { kc get pods -A -l app.kubernetes.io/component=worker -o jsonpath='{.items[0].metadata.namespace}'; }
# worker_pods: "<name> <disk floor> <agent ready>" per worker pod, the
# floor as its agent got it (SB_DISK_FLOOR_RATIO).
worker_pods() {
  kc get pods -A -l app.kubernetes.io/component=worker -o jsonpath='{range .items[*]}{.metadata.name} {.spec.containers[?(@.name=="agent")].env[?(@.name=="SB_DISK_FLOOR_RATIO")].value} {.status.containerStatuses[?(@.name=="agent")].ready}{"\n"}{end}'
}
# workers_floor0 <count>: decommissions each worker whose floor is not 0
# (its AerolNode has the pod's name), so the operator replaces it; true
# once none is left and <count> workers with floor 0 are Ready.
workers_floor0() {
  local name floor ready stale=0 n=0
  while read -r name floor ready; do
    [[ -n "$name" ]] || continue
    if [[ "$floor" != 0 ]]; then
      stale=$((stale + 1))
      kc -n "$ns" annotate aerolnode "$name" aerolvm.io/decommission=true --overwrite >/dev/null 2>&1 || true
    elif [[ "$ready" == true ]]; then
      n=$((n + 1))
    fi
  done < <(worker_pods)
  ((stale == 0 && n >= $1))
}
# not_after <pem file>: the certificate's expiry, in Unix seconds.
not_after() {
  local d
  d="$(openssl x509 -in "$1" -noout -enddate)" || return 1
  python3 -c 'import sys, calendar, time; print(calendar.timegm(time.strptime(sys.argv[1], "%b %d %H:%M:%S %Y %Z")))' "${d#notAfter=}"
}
secret_cert() { # namespace name file
  kc -n "$1" get secret "$2" -o jsonpath='{.data.tls\.crt}' | base64 -d > "$3"
}
condition() { # type: "<status> <reason> <message>"
  kc -n "$ns" get aerolcluster "$cluster" -o json | python3 -c '
import json, sys
for c in json.load(sys.stdin).get("status", {}).get("conditions", []):
    if c["type"] == sys.argv[1]:
        print(c["status"], c.get("reason", ""), c.get("message", ""))' "$1"
}
condition_is() { [[ "$(condition "$1")" == "$2 $3"* ]]; }

# --- the zone ----------------------------------------------------------------
# zone <address> <challenge CNAME target>: edge-dns's Corefile and zone, and
# a restart so CoreDNS reads them now (a ConfigMap reaches a pod in up to a
# minute, and the file plugin reloads only on a higher serial).
zone() {
  local d="$sd/dns" acme_ip
  mkdir -p "$d"
  acme_ip="$(svc_ip "$lab" acme-dns)"
  printf '%s:1053 {\n    file /etc/coredns/db.%s\n    errors\n    log\n}\nauth.acme.lab:1053 {\n    forward . %s:53\n    errors\n}\n' \
    "$domain" "$domain" "$acme_ip" > "$d/Corefile"
  {
    printf '$ORIGIN %s.\n' "$domain"
    printf '@ 30 IN SOA ns.%s. admin.%s. %s 30 30 600 30\n' "$domain" "$domain" "$(date +%s)"
    printf '@ 30 IN NS ns.%s.\n' "$domain"
    printf 'ns 30 IN A %s\n' "$(svc_ip "$lab" edge-dns)"
    printf '@ 30 IN A %s\n' "$1"
    printf '* 30 IN A %s\n' "$1"
    [[ -z "$2" ]] || printf '_acme-challenge 30 IN CNAME %s.\n' "$2"
  } > "$d/db"
  kc -n "$lab" create configmap edge-dns --from-file=Corefile="$d/Corefile" --from-file="db.$domain=$d/db" \
    --dry-run=client -o yaml | kc apply -f - >/dev/null
  if kc -n "$lab" get deploy edge-dns >/dev/null 2>&1; then
    kc -n "$lab" rollout restart deploy/edge-dns >/dev/null
    kc -n "$lab" rollout status deploy/edge-dns --timeout=2m >/dev/null
  fi
}
# ask <type> <name>: what edge-dns answers, as dig +short prints it.
ask() {
  local p rc=0
  forward p 1 "$lab" deploy/edge-dns 1053 || return 1
  dig +tcp +short +time=3 -p "$p" @127.0.0.1 "$1" "$2" || rc=$?
  stop_pfs
  return $rc
}
# ok <command...>: rc is 0 when the command succeeds, else 1. set -e stops
# the kit on a failed command, and a failed check must only be counted.
ok() { if "$@"; then rc=0; else rc=1; fi; }

# --- metrics -------------------------------------------------------------------
# gateway_metrics <pod> <file>: the pod's /v1/metrics, read with the admin
# token (cluster mode keeps it in Secret aerolvm-admin).
gateway_metrics() {
  local p auth="$sd/auth" rc=0
  forward p 2 "$ns" "pod/$1" 21212 || return 1
  ( umask 077; printf 'Authorization: Bearer %s\n' "$(kc -n "$ns" get secret aerolvm-admin -o jsonpath='{.data.token}' | base64 -d)" > "$auth" )
  curl -sf --max-time 10 -H "@$auth" "http://127.0.0.1:$p/v1/metrics" > "$2" || rc=$?
  stop_pfs
  return $rc
}
metric() { # file name: the value, as an integer
  awk -v n="$2" '$1 == n { printf "%d\n", $2 + 0; found = 1 } END { if (!found) exit 1 }' "$1"
}
# served_cert <pod> <file>: the certificate the pod's edge serves for the
# domain, read through a port-forward to its port 443.
served_cert() {
  local p rc=0
  forward p 3 "$ns" "pod/$1" 443 || return 1
  # Python, not openssl s_client: the handshake needs a time limit. A
  # wedged edge accepts the connection and never answers, and s_client
  # then waits for ever.
  python3 -I -c '
import socket, ssl, sys
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=20) as raw:
    with ctx.wrap_socket(raw, server_hostname=sys.argv[2]) as tls:
        sys.stdout.write(ssl.DER_cert_to_PEM_cert(tls.getpeercert(binary_form=True)))
' "$p" "$domain" > "$2" 2>/dev/null || rc=$?
  stop_pfs
  return $rc
}
operator_metrics() { # file
  local p pod rc=0
  pod="$(kc -n "$ns" get pods -l app.kubernetes.io/component=operator -o jsonpath='{.items[0].metadata.name}')"
  forward p 4 "$ns" "pod/$pod" 8080 || return 1
  curl -sf --max-time 10 "http://127.0.0.1:$p/metrics" > "$1" || rc=$?
  stop_pfs
  return $rc
}
gateways() { kc -n "$ns" get pods -l app.kubernetes.io/component=gateway --field-selector=status.phase=Running -o jsonpath='{.items[*].metadata.name}'; }
# edge_matches <expiry> <tag>: every gateway serves a certificate with that
# expiry and reports it in aerolvm_edge_cert_not_after_unix, with no name
# missing. Writes what it read to evidence/<tag>-<pod>.*.
edge_matches() {
  local pod got served
  for pod in $(gateways); do
    gateway_metrics "$pod" "$sd/evidence/$2-$pod.metrics" || return 1
    served_cert "$pod" "$sd/evidence/$2-$pod.served.pem" || return 1
    got="$(metric "$sd/evidence/$2-$pod.metrics" aerolvm_edge_cert_not_after_unix)" || return 1
    served="$(not_after "$sd/evidence/$2-$pod.served.pem")" || return 1
    [[ "$got" == "$1" && "$served" == "$1" ]] || return 1
    [[ "$(metric "$sd/evidence/$2-$pod.metrics" aerolvm_edge_cert_names_missing)" == 0 ]] || return 1
  done
}
# alert_test <tag> <series line> <want>: promtool runs the chart's rules on
# the series as scraped, held for 20 minutes; want 1 (the alert fires at
# 16m, after its for: 15m) or 0 (it does not).
alert_test() {
  local f="$sd/evidence/$1.promtool.yaml" exp
  [[ "${2##* }" == "$((1 - $3))" ]] || return 1
  if [[ "$3" == 1 ]]; then exp=$'\n          - labels: "{}"\n            value: 1'; else exp=' []'; fi
  printf 'rule_files:\n  - %s\nevaluation_interval: 1m\ntests:\n  - interval: 1m\n    input_series:\n      - series: %s\n        values: "%sx20"\n    promql_expr_test:\n      - expr: count(ALERTS{alertname="AerolVMEdgeDNSNotOnEdge",alertstate="firing"})\n        eval_time: 16m\n        exp_samples:%s\n' \
    "$ROOT/charts/aerolvm/monitoring/rules.yaml" "'${2% *}'" "${2##* }" "$exp" > "$f"
  "$PROMTOOL" test rules "$f" > "$sd/evidence/$1.promtool.txt" 2>&1
}
dns_ok_series() { grep '^aerolvm_edge_dns_ok{' "$1" | grep "aerolcluster=\"$cluster\"" | grep "aerolcluster_namespace=\"$ns\"" || true; }

# verify <tag>: aerolvm k8s verify in a Job; its JSON in evidence/<tag>.json,
# the edge rules' lines and a count of all rules in evidence/<tag>.edge.
# The Job reads the admin token from its own namespace (verify-token), for
# the probe sandbox.
verify() {
  local name out="$sd/evidence/$1"
  name="verify-$1-$(date +%s)"
  : > "$out.edge"
  copy_token
  sed -e "s|@NAME@|$name|" -e "s|@LAB_IMAGE@|$lab_image|" -e "s|@NS@|$ns|g" -e "s|@WORKER_NS@|$(worker_ns)|" \
    -e "s|@CLUSTER@|$cluster|g" -e "s|@EDGE_DNS_IP@|$(svc_ip "$lab" edge-dns)|" "$L/verify.yaml" | kc apply -f - >/dev/null
  wait_for 600 job_done "$name" || { say "verify $1: the Job did not finish"; return 0; }
  kc -n "$lab" logs "job/$name" > "$out.log" 2>&1 || true
  python3 -c '
import json, sys
# The pod log holds stderr too, and its lines ("aerolvm: ...") can land in
# the middle of the JSON.
lines = [l for l in open(sys.argv[1]).read().splitlines(keepends=True) if not l.startswith("aerolvm: ")]
start = next(i for i, l in enumerate(lines) if l.startswith("{"))
doc = json.JSONDecoder().raw_decode("".join(lines[start:]))[0]
json.dump(doc, open(sys.argv[2], "w"), indent=2)
count = {}
for c in doc["checks"]:
    count[c["result"]] = count.get(c["result"], 0) + 1
    if "edge" in c["name"] or "_acme-challenge" in c["name"]:
        print(c["result"].upper(), c["name"] + ":", c.get("detail", ""))
others = [c["result"].upper() + " " + c["name"] for c in doc["checks"] if c["result"] != "pass" and "edge" not in c["name"]]
print("verify ok=%s: %s; not passed, apart from the edge rules: %s" % (doc["ok"], ", ".join("%d %s" % (n, r) for r, n in sorted(count.items())),
      "; ".join(others) or "none"))' "$out.log" "$out.json" > "$out.edge" || echo "verify $1: no JSON in its log" > "$out.edge"
  sed 's/^/  /' "$out.edge" | tee -a "$report"
}
# copy_token: the admin token into the lab namespace (Secret verify-token),
# for verify's Job and the routing step's fetcher pod. Through a pipe, so
# it is on no command line.
copy_token() {
  kc -n "$ns" get secret aerolvm-admin -o json | python3 -c '
import json, sys
s = json.load(sys.stdin)
print(json.dumps({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "verify-token", "namespace": sys.argv[1]},
                  "data": {"token": s["data"]["token"]}}))' "$lab" | kc apply -f - >/dev/null
}
job_done() { [[ -n "$(kc -n "$lab" get job "$1" -o jsonpath='{.status.succeeded}{.status.failed}')" ]]; }
edge_rule() { grep -q "^$2 the $3" "$sd/evidence/$1.edge"; } # tag RESULT rule-start

lab_image_tag() { cat "$sd/image/acme-dns" "$sd/image/pebble" "$sd/image/aerolvm" "$sd/image/kubectl" | shasum -a 256 | cut -c1-12; }

step_setup() {
  local arch src p login
  echo "== setup"
  case "$(docker info --format '{{.Architecture}}')" in aarch64|arm64) arch=arm64 ;; *) arch=amd64 ;; esac
  mkdir -p "$sd/image" "$sd/src"
  # acme-dns and Pebble from their release commits; go build runs none of
  # their code. Pebble vendors its modules.
  for src in "acme-dns https://github.com/joohoi/acme-dns.git $acme_dns_commit" \
    "pebble https://github.com/letsencrypt/pebble.git $pebble_commit"; do
    set -- $src
    if [[ "$(git -C "$sd/src/$1" rev-parse HEAD 2>/dev/null)" != "$3" ]]; then
      mkdir -p "$sd/src/$1"
      git -C "$sd/src/$1" init -q
      git -C "$sd/src/$1" fetch -q --depth 1 "$2" "$3"
      git -C "$sd/src/$1" -c advice.detachedHead=false checkout -q FETCH_HEAD
    fi
    [[ "$(git -C "$sd/src/$1" rev-parse HEAD)" == "$3" ]] || { say "FAIL setup: $1 is not at $3"; exit 1; }
  done
  (cd "$sd/src/acme-dns" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -o "$sd/image/acme-dns" .)
  (cd "$sd/src/pebble" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -o "$sd/image/pebble" ./cmd/pebble)
  (cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -o "$sd/image/aerolvm" ./cmd/aerolvm)
  docker cp "$kind_cluster-control-plane:/usr/bin/kubectl" "$sd/image/kubectl" >/dev/null
  printf 'FROM scratch\nCOPY acme-dns pebble aerolvm kubectl /\nENV PATH=/\n' > "$sd/image/Dockerfile"
  lab_image="aerolvm-edgelab:$(lab_image_tag)"
  docker build -q -t "$lab_image" "$sd/image" >/dev/null
  kind load docker-image "$lab_image" --name "$kind_cluster" >/dev/null

  kc apply -f "$L/lab.yaml" >/dev/null
  kc -n "$lab" wait --for=condition=Ready certificate/edgelab-ca certificate/pebble-tls --timeout=2m >/dev/null
  # The zone before CoreDNS starts; its challenge record once acme-dns has
  # given the account.
  zone "$(svc_ip "$ns" "$cluster-gateway")" ""
  sed -e "s|@LAB_IMAGE@|$lab_image|g" -e "s|@ACME_DNS_IP@|$(svc_ip "$lab" acme-dns)|" \
    -e "s|@EDGE_DNS_IP@|$(svc_ip "$lab" edge-dns)|" \
    -e "s|@COREDNS_IMAGE@|$(kc -n kube-system get deploy coredns -o jsonpath='{.spec.template.spec.containers[0].image}')|" \
    "$L/apps.yaml" | kc apply -f - >/dev/null
  kc -n "$lab" rollout status deploy/acme-dns deploy/pebble deploy/edge-dns --timeout=3m >/dev/null

  # The login, as enrollment would hand it over: acme-dns's /register.
  login="$sd/login.json"
  if ! kc -n "$ns" get secret edge-acme-dns-login >/dev/null 2>&1; then
    forward p 5 "$lab" svc/acme-dns 80
    ( umask 077; curl -sf --max-time 10 -X POST "http://127.0.0.1:$p/register" > "$login" )
    stop_pfs
    python3 -c '
import json, sys
l = json.load(open(sys.argv[1]))
print(json.dumps({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "edge-acme-dns-login", "namespace": sys.argv[2]},
                  "stringData": {k: l[k] for k in ("username", "password", "subdomain", "fulldomain")}}))' "$login" "$ns" |
      kc apply -f - >/dev/null
  fi
  fulldomain="$(kc -n "$ns" get secret edge-acme-dns-login -o jsonpath='{.data.fulldomain}' | base64 -d)"
  zone "$(svc_ip "$ns" "$cluster-gateway")" "$fulldomain"
  say "setup: _acme-challenge.$domain -> $(ask CNAME "_acme-challenge.$domain" | tr '\n' ' ')"

  # cert-manager checks a DNS-01 record before it asks the CA to: through
  # edge-dns only, as the domain's own DNS.
  local edge_dns args
  edge_dns="$(svc_ip "$lab" edge-dns)"
  args="$(kc -n cert-manager get deploy cert-manager -o jsonpath='{.spec.template.spec.containers[0].args}')"
  if [[ "$args" != *"--dns01-recursive-nameservers=$edge_dns:53"* ]]; then
    kc -n cert-manager patch deploy cert-manager --type=json -p "[
      {\"op\":\"add\",\"path\":\"/spec/template/spec/containers/0/args/-\",\"value\":\"--dns01-recursive-nameservers=$edge_dns:53\"},
      {\"op\":\"add\",\"path\":\"/spec/template/spec/containers/0/args/-\",\"value\":\"--dns01-recursive-nameservers-only\"}]" >/dev/null
    kc -n cert-manager rollout status deploy/cert-manager --timeout=3m >/dev/null
  fi

  # The chart again, with the edge's certificate from acme-dns.
  {
    printf 'edge:\n  certManager:\n    issuerRef:\n      name: ""\n'
    printf '  acmeDNS:\n    host: http://acme-dns.%s.svc\n    loginSecret: edge-acme-dns-login\n    allowInsecureHTTP: true\n' "$lab"
    printf '    server: https://pebble.%s.svc:14000/dir\n    caBundle: |\n' "$lab"
    kc -n "$lab" get secret edgelab-ca -o jsonpath='{.data.ca\.crt}' | base64 -d | sed 's/^/      /'
    printf '  dnsCheck:\n    nameservers: ["%s"]\n' "$edge_dns"
    printf 'cluster:\n  gateways:\n    service:\n      type: LoadBalancer\n'
    # Every kind node's sandbox volume is the one Docker disk this
    # machine's other clusters and images fill too: with the default 20%
    # floor, verify's probe sandbox fails "at capacity" on a laptop with
    # little of it free. The floor guards a worker's own disk, which this
    # lab does not test.
    printf 'worker:\n  diskFloorRatio: "0"\n'
  } > "$sd/values-edgelab.yaml"
  "$HELM" --kube-context "$ctx" upgrade "$release" "$ROOT/charts/aerolvm" -n "$ns" --reuse-values \
    -f "$sd/values-edgelab.yaml" --wait=false >/dev/null
  wait_for 180 gateway_is_lb || { say "FAIL setup: the operator did not make $cluster-gateway a LoadBalancer"; exit 1; }
  # A worker reads the floor when its pod is made, and the operator makes
  # a new worker pod only for a version change or a decommission: the
  # workers k8s-dev.sh made keep 20% until they are replaced.
  local workers
  workers="$(worker_pods | wc -l | tr -d ' ')"
  wait_for 900 workers_floor0 "$workers" ||
    { say "FAIL setup: $workers workers with disk floor 0 not Ready in 15 min"; exit 1; }
  # kind has no load balancer: the Service's own address stands in for it.
  local gw_ip
  gw_ip="$(svc_ip "$ns" "$cluster-gateway")"
  kc -n "$ns" patch svc "$cluster-gateway" --subresource=status --type=merge \
    -p "{\"status\":{\"loadBalancer\":{\"ingress\":[{\"ip\":\"$gw_ip\"}]}}}" >/dev/null
  [[ "$(ask A "$domain")" == "$gw_ip" ]] || zone "$gw_ip" "$fulldomain"
  say "setup: $domain and *.$domain -> $(ask A "$domain"), the load balancer $gw_ip"
  echo "$lab_image" > "$sd/lab-image"
}
gateway_is_lb() { [[ "$(kc -n "$ns" get svc "$cluster-gateway" -o jsonpath='{.spec.type}')" == LoadBalancer ]]; }

issued_by_pebble() {
  secret_cert "$ns" "$release-edge-tls" "$sd/evidence/secret.pem" &&
    openssl x509 -in "$sd/evidence/secret.pem" -noout -issuer | grep -q Pebble
}
account_holds_login() { # file
  python3 -c '
import json, sys
a = json.load(open(sys.argv[1]))[sys.argv[2]]
assert a["fulldomain"] == sys.argv[3], a["fulldomain"]
assert all(a[k] for k in ("username", "password", "subdomain"))' "$1" "$domain" "$fulldomain_now" 2>/dev/null
}
verify_ok() {
  edge_rule verify-ok PASS "edge domain" && edge_rule verify-ok PASS "edge certificate" &&
    grep -q "$domain:443 serves it" "$sd/evidence/verify-ok.edge" && edge_rule verify-ok PASS "_acme-challenge" &&
    grep -q "^verify ok=True" "$sd/evidence/verify-ok.edge"
}

# --- ingress proxy routing on the gateways (#1997) ------------------------------
# The chart turns routing on for gateways, and a gateway that cannot use it
# falls back to per-sandbox Caddy routes. Links still work then, so only
# these checks notice: each gateway's own log, a link fetched at each
# gateway pod's address, the edge's aerolvm_route lookups and the edge's
# config.

# routing_state <sandboxd log>: how the log's last ingress proxy routing
# decision ended. committed means engaged with the ingress index and the
# edge's aerolvm_route handler, then committed with the plugin's lookup,
# and nothing undone after. A later boot's lines replace an earlier one's.
# The messages and keys are internal/service/ingress_routing.go's and
# pkg/daemon/ingress_routing_wiring.go's (slog text).
routing_state() {
  awk '
    / msg="ingress proxy routing engaged"/ {
      l = $0 " "
      s = (l ~ / ingress_index=true / && l ~ / ingress_dial=aerolvm_route /) ? "engaged" : "engaged without the index or the aerolvm_route handler"
      next
    }
    / msg="ingress proxy routing committed"/ {
      l = $0 " "
      if (s == "engaged") s = (l ~ / route_lookup=aerolvm_route / && l ~ / ingress_dial=aerolvm_route /) ? "committed" : "committed without the aerolvm_route handler"
      next
    }
    / msg="ingress proxy routing committed with / { s = "committed with Caddy stock lookup"; next }
    / msg="ingress proxy routing refused/ { s = "refused"; next }
    / msg="ingress proxy routing commit failed/ { s = "commit failed, rolled back"; next }
    / msg="ingress proxy routing turned off/ { s = "turned off"; next }
    / msg="ingress proxy routing rolled back/ { s = "rolled back"; next }
    END { print (s == "" ? "no ingress proxy routing line" : s) }' "$1"
}

# gateways_wanted: how many gateways the AerolCluster keeps, counted as
# the operator counts them (wantedGateways in
# operator/internal/controller/cluster_controller.go): gateways.minReplicas,
# and at least one per zone. An unset minReplicas is 0, as it is to the
# operator. Nothing when the AerolCluster cannot be read.
gateways_wanted() {
  local out min zones
  out="$(kc -n "$ns" get aerolcluster "$cluster" -o jsonpath='{.spec.gateways.minReplicas}|{.spec.zones[*]}' 2>/dev/null)" || return 0
  min="${out%%|*}" min="${min:-0}"
  zones="$(wc -w <<<"${out#*|}" | tr -d ' ')"
  [[ "$min" =~ ^[0-9]+$ ]] || return 0
  echo $((min > zones ? min : zones))
}

# running_gateways <wanted>: the Running gateway pods, read again every 5 s
# for up to 2 minutes until at least <wanted> run. A gateway that is still
# starting (a failover step just deleted one) gets time to come up; one
# stuck in Pending is then named by gateways_missing.
running_gateways() {
  local running end=$((SECONDS + 120))
  running="$(gateways)"
  while [[ "$1" =~ ^[0-9]+$ ]] && (($(wc -w <<<"$running") < $1)) && ((SECONDS < end)); do
    sleep 5
    running="$(gateways)"
  done
  printf '%s' "$running"
}

# gateways_missing <wanted> <running gateway pods>: nothing when at least
# <wanted> run, else what is short. The checks read only Running pods, so
# without this a gateway stuck in Pending would pass by being left out.
gateways_missing() {
  local have
  have="$(wc -w <<<"$2" | tr -d ' ')"
  if [[ ! "$1" =~ ^[0-9]+$ ]]; then
    printf ' the AerolCluster'"'"'s gateway count (gateways.minReplicas, zones) could not be read;'
  elif ((have < $1)); then
    printf ' %d of %d gateway pods run;' "$have" "$1"
  fi
}

# routing_engaged: each gateway's sandboxd log (evidence/routing-<pod>.log)
# ends on committed, and every gateway the AerolCluster wants runs.
routing_engaged() {
  local pod state bad=0 states="" want running short
  want="$(gateways_wanted)"
  running="$(running_gateways "$want")"
  for pod in $running; do
    kc -n "$ns" logs "$pod" -c agent > "$sd/evidence/routing-$pod.log" 2>&1 || true
    state="$(routing_state "$sd/evidence/routing-$pod.log")"
    [[ "$state" == committed ]] || bad=1
    states="$states $pod: $state;"
  done
  [[ -n "$states" ]] || { bad=1; states=" no gateway pod runs"; }
  short="$(gateways_missing "$want" "$running")"
  [[ -z "$short" ]] || { bad=1; states="$states$short"; }
  check gateway-routing-engaged "$bad" "each gateway's sandboxd engaged ingress proxy routing with ingress_index=true ingress_dial=aerolvm_route, and committed it with route_lookup=aerolvm_route:$states"
}

# The fetcher pod's API call: <method> <path> [<json>] to a gateway's API as
# the admin, printed as "<code> <body on one line>". The token is read from
# the mounted Secret in the pod.
api_py='import json, os, sys, urllib.error, urllib.request
data = sys.argv[3].encode() if len(sys.argv) > 3 else None
with open("/var/run/edgelab/token") as f:
    token = f.read().strip()
req = urllib.request.Request(os.environ["EDGELAB_API"] + "/v1" + sys.argv[2], data=data, method=sys.argv[1],
                             headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
try:
    with urllib.request.urlopen(req, timeout=300) as r:
        code, body = r.status, r.read()
except urllib.error.HTTPError as e:
    code, body = e.code, e.read()
except (OSError, ValueError) as e:
    code, body = 0, str(e).encode()
print("%03d %s" % (code, " ".join(body.decode("utf-8", "replace").split())))'

# The fetcher pod's fetch: https://<host>/ at <address>:443, with <host> as
# the TLS name and the Host, printed as "<code> <body>" or "000 <error>".
fetch_py='import socket, ssl, sys
host, addr = sys.argv[1], sys.argv[2]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
data = b""
try:
    with socket.create_connection((addr, 443), 10) as raw:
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
head, _, body = data.partition(b"\r\n\r\n")
parts = head.decode("latin-1").split("\r\n")[0].split(" ")
code = parts[1] if len(parts) > 1 and parts[1].isdigit() else "000"
print(code + " " + " ".join(body.decode("utf-8", "replace").split())[:200])'

# caddy_get_pl GETs a path from the edge's admin API, in the gateway's agent
# container (SB_CADDY_ADMIN_URL, the admin socket on the chart's pods; the
# agent image has perl but no curl), and prints the body.
# shellcheck disable=SC2016
caddy_get_pl='use strict; use IO::Socket::INET; use IO::Socket::UNIX;
my $u = $ENV{SB_CADDY_ADMIN_URL} || "http://127.0.0.1:2019"; my $s;
if ($u =~ m{^unix://(.+)$}) { $s = IO::Socket::UNIX->new(Peer => $1) }
elsif ($u =~ m{^https?://([^/]+)}) { $s = IO::Socket::INET->new(PeerAddr => $1) }
$s or die "no Caddy admin API at $u\n";
alarm 30;
print $s "GET $ARGV[0] HTTP/1.0\r\nHost: localhost\r\n\r\n";
local $/; my $r = <$s> // ""; my ($h, $b) = split /\r\n\r\n/, $r, 2;
die "Caddy admin: no 200 answer\n" unless $h =~ m{^HTTP/1\.\d 200 };
print $b;'

# fetcher_up: the fetcher pod (edgelab/fetch.yaml) in the lab namespace. A
# link must be fetched from a pod: a port-forward arrives on the gateway's
# loopback, which the edge's first route keeps on that node's own server
# (421 in routing mode), and no load balancer reaches the pod's address
# from this machine.
fetcher_up() {
  [[ "$(kc -n "$lab" get pod edgelab-fetch -o jsonpath='{.status.phase}' 2>/dev/null || true)" == Running ]] && return 0
  "$ROOT/scripts/kind-load-image.sh" "$kind_cluster" "$python_image" || return 1
  kc get namespace "$lab" >/dev/null 2>&1 || kc create namespace "$lab" >/dev/null || return 1
  copy_token || return 1
  kc -n "$lab" delete pod edgelab-fetch --ignore-not-found --wait=true >/dev/null || return 1
  sed -e "s|@PYTHON_IMAGE@|$python_image|" -e "s|@API@|http://$cluster-gateways.$ns.svc:21212|" "$L/fetch.yaml" |
    kc apply -f - >/dev/null || return 1
  kc -n "$lab" wait --for=condition=Ready pod/edgelab-fetch --timeout=3m >/dev/null
}
lab_api() { kc -n "$lab" exec edgelab-fetch -- python3 -I -c "$api_py" "$@" 2>&1 | tail -n 1 || true; }
# fetch_at <host> <address>: fetch_py's answer; kubectl's own error is no
# answer either.
fetch_at() {
  local out
  out="$(kc -n "$lab" exec edgelab-fetch -- python3 -I -c "$fetch_py" "$1" "$2" 2>&1 | tail -n 1)" || true
  [[ "$out" =~ ^[0-9]{3}( |$) ]] || out="000 $(cut -c1-150 <<<"$out")"
  printf '%s' "$out"
}
edge_get() { kc -n "$ns" exec "$1" -c agent -- perl -e "$caddy_get_pl" "$2" 2>/dev/null; }
# answer_field <name> "<code> <json>": the JSON's top-level field.
answer_field() {
  python3 -I -c 'import json, sys; print(json.loads(sys.argv[2].split(" ", 1)[1])[sys.argv[1]])' "$1" "$2" 2>/dev/null
}
# lookups <status JSON>: the aerolvm_route handler's lookup count
# (caddymod L4AdminPath).
lookups() { sed -n 's/.*"lookups":\([0-9][0-9]*\).*/\1/p' <<<"$1"; }
drop_link_sandbox() {
  [[ -n "$link_sandbox" ]] || return 0
  lab_api DELETE "/sandboxes/$link_sandbox" >/dev/null
  link_sandbox=""
}

# link_verdict <answer> <lookups before> <lookups after> <config file>
# <sandbox id>: nothing when the gateway answered the link with the
# sandbox's own page, its aerolvm_route handler looked the host up, and its
# Caddy config names no route of the sandbox's own; else what was wrong. A
# gateway on per-sandbox routes answers the link too, but through a route
# that names the sandbox, with no lookup.
link_verdict() {
  local why=""
  [[ "$1" == "200 edgelab-routing" ]] || why="$why the link answered \"$(cut -c1-100 <<<"$1")\";"
  if [[ ! "$2" =~ ^[0-9]+$ || ! "$3" =~ ^[0-9]+$ ]]; then
    why="$why no aerolvm_route lookup count (${2:-none} -> ${3:-none});"
  elif (($3 <= $2)); then
    why="$why the aerolvm_route handler did no lookup ($2 -> $3);"
  fi
  if [[ ! -s "$4" ]]; then
    why="$why its Caddy config could not be read;"
  elif grep -qF "$5" "$4"; then
    why="$why its Caddy config names the sandbox;"
  fi
  printf '%s' "${why# }"
}

# routing_link: an alpine sandbox whose busybox nc answers "edgelab-routing"
# on 8080, exposed; its link fetched from the fetcher pod at each gateway
# pod's address (link_verdict), with each edge's config kept in
# evidence/routing-<pod>.caddy.json. The sandbox goes at the end.
routing_link() {
  local out body id url host pod ip before after answer why end bad=0 detail="" want running short
  if ! fetcher_up; then
    check gateway-routing-link 1 "no fetcher pod in namespace $lab"
    return 0
  fi
  body="$(python3 -I -c 'import json, sys; print(json.dumps({"image": sys.argv[1], "runtime": "docker", "container_command": ["sh", "-c",
    "while :; do printf \"HTTP/1.1 200 OK\\r\\nContent-Length: 15\\r\\nConnection: close\\r\\n\\r\\nedgelab-routing\" | nc -l -p 8080; done"]}))' "$link_image")"
  out="$(lab_api POST /sandboxes "$body")"
  if ! id="$(answer_field id "$out")" || [[ -z "$id" ]]; then
    check gateway-routing-link 1 "a sandbox for the link: $(cut -c1-200 <<<"$out")"
    return 0
  fi
  link_sandbox="$id"
  out="$(lab_api POST "/sandboxes/$id/ports/8080" '{}')"
  url="$(answer_field public_url "$out")" || url=""
  host="${url#*://}" host="${host%%/*}" host="${host%%:*}"
  if [[ "$host" != *".$domain" ]]; then
    check gateway-routing-link 1 "sandbox $id's port 8080 exposed with a URL on $domain: ${url:-$(cut -c1-200 <<<"$out")}"
    drop_link_sandbox
    return 0
  fi
  want="$(gateways_wanted)"
  running="$(running_gateways "$want")"
  for pod in $running; do
    ip="$(kc -n "$ns" get pod "$pod" -o jsonpath='{.status.podIP}' 2>/dev/null || true)"
    before="$(lookups "$(edge_get "$pod" /aerolvm/l4-route || true)")"
    # The first gateway waits for the sandbox's server to start.
    end=$((SECONDS + 120))
    answer="$(fetch_at "$host" "${ip:-none}")"
    while [[ "$answer" != "200 edgelab-routing" ]] && ((SECONDS < end)); do
      sleep 5
      answer="$(fetch_at "$host" "${ip:-none}")"
    done
    after="$(lookups "$(edge_get "$pod" /aerolvm/l4-route || true)")"
    edge_get "$pod" /config/ > "$sd/evidence/routing-$pod.caddy.json" || : > "$sd/evidence/routing-$pod.caddy.json"
    why="$(link_verdict "$answer" "$before" "$after" "$sd/evidence/routing-$pod.caddy.json" "$id")"
    [[ -z "$why" ]] || bad=1
    detail="$detail $pod at ${ip:-no address}: ${why:-$answer, lookups $before -> $after, no route of its own};"
  done
  [[ -n "$detail" ]] || { bad=1; detail=" no gateway pod runs"; }
  short="$(gateways_missing "$want" "$running")"
  [[ -z "$short" ]] || { bad=1; detail="$detail$short"; }
  check gateway-routing-link "$bad" "sandbox $id's link $host answers from a pod in $lab at each gateway pod's address, through the edge's aerolvm_route handler, and no gateway's Caddy config names the sandbox:$detail"
  drop_link_sandbox
}

step_routing() {
  echo "== routing"
  routing_engaged
  routing_link
}

step_run() {
  local expiry f series rc
  lab_image="$(cat "$sd/lab-image")"
  echo "== run"
  # account
  f="$sd/evidence/account.json"
  ok wait_for 120 account_written "$f"
  [[ "$rc" == 0 ]] && ok account_holds_login "$f"
  check account "$rc" "Secret $cluster-edge-acme-dns holds the login for $domain; EdgeACMEDNS: $(condition EdgeACMEDNS)"
  rm -f "$f"

  # issued
  ok wait_for 300 issued_by_pebble
  check issued "$rc" "$(openssl x509 -in "$sd/evidence/secret.pem" -noout -issuer -enddate | tr '\n' ' ')$(openssl x509 -in "$sd/evidence/secret.pem" -noout -text | grep -o 'DNS:[^,]*' | tr '\n' ' ')"
  expiry="$(not_after "$sd/evidence/secret.pem")"

  # served: the mounted Secret reaches the pods in about a minute, and each
  # watch looks once a minute.
  ok wait_for 240 edge_matches "$expiry" served
  check served "$rc" "every gateway ($(gateways)) serves the Pebble certificate, and its aerolvm_edge_cert_not_after_unix is $expiry, that certificate's notAfter, with aerolvm_edge_cert_names_missing 0"

  # dns-ok
  ok wait_for 180 condition_is EdgeDNS True OnEdge
  check dns-ok-condition "$rc" "EdgeDNS: $(condition EdgeDNS)"
  operator_metrics "$sd/evidence/dns-ok.metrics" || true
  series="$(dns_ok_series "$sd/evidence/dns-ok.metrics")"
  ok alert_test dns-ok "$series" 0
  check dns-ok-alert "$rc" "$series; AerolVMEdgeDNSNotOnEdge does not fire on it (promtool)"

  # verify-ok
  verify verify-ok
  ok verify_ok
  check verify-ok "$rc" "verify passes, every rule (a docker probe sandbox too), and says the edge serves the Secret's certificate"
  # Pebble's root is not one the verify Job trusts: the chain rule warns,
  # and verify still passes (review of #1940, P3-R2-6).
  ok edge_rule verify-ok WARN "edge certificate's chain"
  check verify-chain-warns "$rc" "the chain rule warns about Pebble's root, which the verify Job does not trust, and verify still passes"

  # gateway-routing, before p2-1 and dns-wrong change the edge.
  step_routing

  # p2-1
  step_p21 "$expiry"

  # dns-wrong
  zone_moved="$fulldomain_now"
  zone "$wrong_ip" "$fulldomain_now"
  ok wait_for 240 condition_is EdgeDNS False WrongAddress
  check dns-wrong-condition "$rc" "EdgeDNS: $(condition EdgeDNS)"
  operator_metrics "$sd/evidence/dns-wrong.metrics" || true
  series="$(dns_ok_series "$sd/evidence/dns-wrong.metrics")"
  ok alert_test dns-wrong "$series" 1
  check dns-wrong-alert "$rc" "$series; AerolVMEdgeDNSNotOnEdge fires on it after 15 minutes (promtool)"
  verify verify-dns-wrong
  ok edge_rule verify-dns-wrong FAIL "edge domain"
  check verify-dns-wrong "$rc" "verify fails the DNS rule"
  put_back
  ok wait_for 240 condition_is EdgeDNS True OnEdge
  check dns-back "$rc" "records put back; EdgeDNS: $(condition EdgeDNS)"
  say "== $failed failed"
  [[ "$failed" == 0 ]]
}
account_written() {
  fulldomain_now="$(kc -n "$ns" get secret edge-acme-dns-login -o jsonpath='{.data.fulldomain}' | base64 -d)"
  kc -n "$ns" get secret "$cluster-edge-acme-dns" -o jsonpath='{.data.acmedns\.json}' 2>/dev/null | base64 -d > "$1" && [[ -s "$1" ]]
}

# step_p21 <expiry of the certificate served>: a certificate whose key is
# not the Secret's. cert-manager is stopped so it does not mend the Secret
# first.
step_p21() {
  local saved="$sd/p21" pod before="" after="" bad=0 rc
  mkdir -p "$saved"
  ( umask 077; kc -n "$ns" get secret "$release-edge-tls" -o jsonpath='{.data.tls\.crt}' > "$saved/tls.crt.b64" )
  for pod in $(gateways); do
    gateway_metrics "$pod" "$sd/evidence/p21-before-$pod.metrics" || true
    before="$before $pod=$(metric "$sd/evidence/p21-before-$pod.metrics" aerolvm_edge_cert_reload_failures_total || echo 0)"
  done
  p21_saved="$saved/tls.crt.b64"
  kc -n cert-manager scale deploy cert-manager --replicas=0 >/dev/null
  kc -n cert-manager wait --for=delete pod -l app.kubernetes.io/component=controller --timeout=2m >/dev/null 2>&1 || true
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$saved/other.key" -out "$saved/other.crt" -days 30 \
    -subj "/CN=$domain" -addext "subjectAltName=DNS:$domain,DNS:*.$domain" 2>/dev/null
  printf '{"data":{"tls.crt":"%s"}}' "$(base64 < "$saved/other.crt" | tr -d '\n')" > "$saved/patch.json"
  kc -n "$ns" patch secret "$release-edge-tls" --type=merge --patch-file "$saved/patch.json" >/dev/null
  wait_for 300 reload_failed_everywhere "$before" || bad=1
  edge_matches "$1" p21-after || bad=1
  for pod in $(gateways); do
    after="$after $pod=$(metric "$sd/evidence/p21-after-$pod.metrics" aerolvm_edge_cert_reload_failures_total || echo '?')"
    # The line the runbook (AerolVMEdgeCertReloadFailing) greps for.
    kc -n "$ns" logs "$pod" -c agent --since=10m 2>/dev/null | grep "did not reload" | tail -n 1 > "$sd/evidence/p21-$pod.log" || true
  done
  check p2-1-metric "$bad" "the Secret's new certificate (its key is not the Secret's; notAfter $(not_after "$saved/other.crt")) is refused: reload failures$before ->$after; every gateway serves the Pebble one, and its metric stays $1"
  say "  $(cut -c1-330 "$sd/evidence/p21-$pod.log")"
  # The edge's own check (caddymod tls-pairs) held the reload back, so
  # Caddy never refused one: the trigger of the #1958 wedge never happens.
  bad=0
  for pod in $(gateways); do
    grep -q "the edge would refuse these certificate files" "$sd/evidence/p21-$pod.log" || bad=1
    # Caddy logs the check's own 422 ("load_files[0] ..."): it ran in this
    # edge. A refused reload would log "loading new config: ..." instead.
    kc -n "$ns" logs "$pod" -c edge --since=10m > "$sd/evidence/p21-$pod.edge.log" 2>/dev/null || bad=1
    grep -q "load_files\\[0\\].*private key does not match public key" "$sd/evidence/p21-$pod.edge.log" || bad=1
    ! grep -q "loading new config.*private key does not match public key" "$sd/evidence/p21-$pod.edge.log" || bad=1
  done
  check p21-held-back "$bad" "each gateway's sandboxd held the reload back on the edge's own check, the check ran in each edge, and no Caddy refused a reload"
  verify verify-p21
  ok grep -q "^FAIL the edge certificate.*serves another certificate" "$sd/evidence/verify-p21.edge"
  check p2-1-verify "$rc" "verify fails: the edge serves another certificate than the Secret's"
  put_back
  kc -n cert-manager rollout status deploy/cert-manager --timeout=3m >/dev/null
  rm -f "$saved/other.key" "$saved/patch.json"
}
# reload_failed_everywhere "<pod>=<count> ...": each gateway's reload
# failures rose above the count before.
reload_failed_everywhere() {
  local kv pod n now
  for kv in $1; do
    pod="${kv%%=*}" n="${kv#*=}"
    gateway_metrics "$pod" "$sd/evidence/p21-after-$pod.metrics" || return 1
    now="$(metric "$sd/evidence/p21-after-$pod.metrics" aerolvm_edge_cert_reload_failures_total)" || return 1
    ((now > n)) || return 1
  done
}

step_teardown() {
  echo "== teardown"
  kc -n cert-manager get deploy cert-manager >/dev/null 2>&1 && kc -n cert-manager scale deploy cert-manager --replicas=1 >/dev/null
  kc delete clusterrolebinding edgelab-verify --ignore-not-found >/dev/null
  kc delete namespace "$lab" --ignore-not-found --wait=false >/dev/null
  echo "edgelab.sh: the lab is gone; the kind cluster goes with AEROL_KIND_CLUSTER=$kind_cluster scripts/k8s-dev.sh down"
}

# Sourced with no step (the safety tests): the functions and the trap only.
if [[ $# -eq 0 ]]; then
  (return 0 2>/dev/null) && return 0
  echo "usage: edgelab.sh <state-dir> setup|run|routing|teardown ..." >&2
  exit 2
fi
say "== $(date -u +%Y-%m-%dT%H:%M:%SZ) edgelab.sh $* (aerolvm at $(git -C "$ROOT" rev-parse HEAD))"
for s in "$@"; do
  case "$s" in
    setup) step_setup ;;
    run) step_run ;;
    routing)
      step_routing
      say "== $failed failed"
      [[ "$failed" == 0 ]]
      ;;
    teardown) step_teardown ;;
    *) echo "edgelab.sh: unknown step $s (setup, run, routing, teardown)" >&2; exit 2 ;;
  esac
done
