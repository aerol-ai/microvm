#!/bin/bash
# guard.sh: a managed EKS stack's issuer guard, live on kind. userdata.sh
# sources it for AEROL_FCKIND_PROOF=guard, before any image build: the
# guard needs only cert-manager and approver-policy.
#
# proof_guard runs the stack's own installer functions (approval_off,
# approver_policy, approval_policies, trial_cas, approve_trial_ca), cut
# out of packaging/eks/aerolvm-eks.yaml, on a kind cluster with the
# cert-manager release the stack pins. Then:
#   - the trial CAs wait until the installer approves them, once;
#   - the operator's account gets a sub-CA from the cell's root;
#   - another account's CA request to the root, and a Certificate for a
#     CA under the root (which cert-manager asks for), wait unsigned;
#   - a node certificate from the data-plane CA is approved, a CA from it
#     is denied, and node names from another namespace wait unsigned;
#   - the operator webhook's CA and serving certificate are issued;
#   - a trial CA's renewal waits for a person.

# guard_installer prints the stack's INSTALLER_SCRIPT as CodeBuild gets it:
# the block scalar under its Name, less the block's 14-space indent.
guard_installer() { # <stack template>
  awk 'p && $0 != "" && substr($0, 1, 14) != "              " { exit }
       p { print substr($0, 15); next }
       $0 == "          - Name: INSTALLER_SCRIPT" { n = 1; next }
       n && $0 == "            Value: |" { p = 1 }
       { n = 0 }' "$1"
}

# guard_fn prints one function of the installer, from its "name() {" line
# to the "}" that closes it at the line's start (or the line alone, when
# the function is one line).
guard_fn() { # <installer> <name>
  awk -v f="$2" 'index($0, f "() {") == 1 { print; p = ($0 !~ /; }$/); next }
                 p { print; if ($0 == "}") p = 0 }' "$1"
}

# guard_load defines the stack's guard functions and pins in this shell.
guard_load() { # <stack template>
  local s=/root/installer.sh f
  guard_installer "$1" >"$s"
  {
    grep -E '^(CERT_MANAGER_VERSION|CERT_MANAGER_SHA256|APPROVER_POLICY_[A-Z_]+)=' "$s"
    for f in checksum approval_off approver_policy approval_policies approved_condition trial_cas approve_trial_ca; do
      guard_fn "$s" "$f"
    done
  } >/root/guard-fns.sh
  # shellcheck source=/dev/null
  . /root/guard-fns.sh
  for f in checksum approval_off approver_policy approval_policies approved_condition trial_cas approve_trial_ca; do
    declare -F "$f" >/dev/null || { say "the stack's installer has no $f"; return 1; }
  done
  [ -n "${APPROVER_POLICY_VERSION:-}" ] && [ -n "${CERT_MANAGER_VERSION:-}" ]
}

# guard_verdict: the newest request's verdict for a Certificate, or for a
# CertificateRequest by name: Approved, Denied or pending, and its message.
guard_verdict() { # <namespace> <certificate> | <namespace> cr/<name>
  kubectl -n "$1" get certificaterequests -o json 2>/dev/null | python3 -c '
import json, sys
want = sys.argv[1]
items = [i for i in json.load(sys.stdin)["items"]
         if ("cr/" + i["metadata"]["name"] == want
             or i["metadata"].get("annotations", {}).get("cert-manager.io/certificate-name") == want)]
items.sort(key=lambda i: i["metadata"]["creationTimestamp"])
if not items:
    print("none"); sys.exit()
c = {x["type"]: x for x in items[-1].get("status", {}).get("conditions", [])}
for t in ("Denied", "Approved"):
    if c.get(t, {}).get("status") == "True":
        print(t + " (" + c[t].get("reason", "") + "): " + c[t].get("message", "")[:120]); sys.exit()
print("pending")' "$2"
}

# guard_wait waits up to 60 s for a verdict.
guard_wait() { # <namespace> <certificate> | <namespace> cr/<name>
  local st=""
  for _ in $(seq 1 30); do
    st=$(guard_verdict "$1" "$2")
    [[ "$st" == Approved* || "$st" == Denied* ]] && break
    sleep 2
  done
  echo "$st"
}

guard_ready() { # <namespace> <certificate>
  kubectl -n "$1" wait "certificate/$2" --for=condition=Ready --timeout=90s >/dev/null 2>&1
}

# The sub-CA request the operator makes (subCACertificateRequest): its
# CSR as pkg/enrollwire asks for one, for subCALifetime.
guard_subca_request() { # <name>
  cat <<YAML
apiVersion: cert-manager.io/v1
kind: CertificateRequest
metadata: { name: $1, namespace: aerolvm-system }
spec:
  request: $(base64 -w0 /root/guard-subca.csr)
  isCA: true
  duration: 8760h0m0s
  usages: [digital signature, cert sign, crl sign, server auth, client auth]
  issuerRef: { group: cert-manager.io, kind: ClusterIssuer, name: aerolvm-root }
YAML
}

guard_certificate() { # <namespace> <name> <issuer> <isCA true|false> <uris>
  cat <<YAML | kubectl -n "$1" apply -f - >/dev/null
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: { name: $2 }
spec:
  secretName: $2
  isCA: $4
  commonName: $2
  dnsNames: [aerolvm-cluster-node]
  uris: $5
  usages: [digital signature, server auth, client auth]
  privateKey: { algorithm: ECDSA, size: 256, rotationPolicy: Never }
  issuerRef: { group: cert-manager.io, kind: ClusterIssuer, name: $3 }
YAML
}

proof_guard() {
  local pass=1 st rc
  ok() { say "OK $*"; }
  bad() { say "BAD $*"; pass=0; }
  guard_load packaging/eks/aerolvm-eks.yaml || { say "RESULT FAIL: guard: the stack's guard functions"; return; }
  say "the stack's guard: cert-manager $CERT_MANAGER_VERSION, approver-policy $APPROVER_POLICY_VERSION"
  kind create cluster --name guard --wait 3m >/root/kind.log 2>&1 ||
    { say "RESULT FAIL: guard: kind did not start"; tail -5 /root/kind.log | sed 's/^/FCK   /'; return; }
  # The stack's own steps run with errexit, as in the installer.
  (
    set -e
    curl -fsSL --retry 5 -o /tmp/cert-manager.yaml "https://github.com/cert-manager/cert-manager/releases/download/${CERT_MANAGER_VERSION}/cert-manager.yaml"
    checksum "$CERT_MANAGER_SHA256" /tmp/cert-manager.yaml
    approval_off
    kubectl apply --server-side --force-conflicts -f /tmp/cert-manager.yaml >/dev/null
    kubectl -n cert-manager wait --for=condition=Available deployment --all --timeout=5m >/dev/null
  ) >/root/guard-cm.log 2>&1
  rc=$?
  [ "$rc" = 0 ] || { say "RESULT FAIL: guard: cert-manager"; tail -5 /root/guard-cm.log | sed 's/^/FCK   /'; return; }
  st=$(kubectl -n cert-manager get deployment cert-manager -o jsonpath='{.spec.template.spec.containers[0].args}')
  [[ "$st" == *'"--controllers=*,-certificaterequests-approver"'* ]] && ok "cert-manager runs with its own approval off" || bad "cert-manager's args: $st"
  for ns in aerolvm-system aerolvm-workers outside; do kubectl create namespace "$ns" >/dev/null; done
  ( set -e; approver_policy ) >/root/guard-ap.log 2>&1
  rc=$?
  [ "$rc" = 0 ] || { say "RESULT FAIL: guard: approver-policy"; tail -5 /root/guard-ap.log | sed 's/^/FCK   /'; return; }
  st=$(kubectl get certificaterequestpolicies -o jsonpath='{range .items[*]}{.metadata.name}={.status.conditions[?(@.type=="Ready")].status} {end}')
  [[ "$st" != *=False* && "$st" != *"= "* ]] && ok "approver-policy $APPROVER_POLICY_VERSION, policies $st" || bad "policies not ready: $st"
  st=$(kubectl -n cert-manager get deployment cert-manager-approver-policy -o jsonpath='{.spec.template.spec.containers[0].image}')
  [[ "$st" == *"@$APPROVER_POLICY_IMAGE_DIGEST" ]] && ok "approver-policy's image by digest" || bad "approver-policy's image: $st"

  # The trial CAs: no policy lets cert-manager's account get a CA, so the
  # root's request waits until the installer approves it.
  # shellcheck disable=SC2034 # trial_cas names the CAs after it
  local CLUSTER_NAME=guard
  trial_cas | kubectl apply -f - >/dev/null
  sleep 30
  st=$(guard_verdict cert-manager aerolvm-root)
  [ "$st" = pending ] && ok "the trial root's request waits for the installer" || bad "the trial root's request before the installer: $st"
  ( set -e; approve_trial_ca aerolvm-root; approve_trial_ca aerolvm-data-plane-ca ) >/root/guard-trial.log 2>&1
  rc=$?
  if [ "$rc" = 0 ] && guard_ready cert-manager aerolvm-root && guard_ready cert-manager aerolvm-data-plane-ca; then
    ok "the trial CAs, after the installer's approval: root $(guard_verdict cert-manager aerolvm-root), data plane $(guard_verdict cert-manager aerolvm-data-plane-ca)"
  else
    bad "the trial CAs were not issued"; tail -5 /root/guard-trial.log | sed 's/^/FCK   /'
  fi

  # The operator's sub-CA, and the same request from another account.
  kubectl -n aerolvm-system create serviceaccount aerolvm-operator >/dev/null
  kubectl -n aerolvm-system create role guard-requests --verb=create,get --resource=certificaterequests.cert-manager.io >/dev/null
  kubectl -n aerolvm-system create rolebinding guard-requests --role=guard-requests \
    --serviceaccount=aerolvm-system:aerolvm-operator --serviceaccount=aerolvm-system:default >/dev/null
  openssl ecparam -name prime256v1 -genkey -noout -out /root/guard-subca.key
  openssl req -new -key /root/guard-subca.key -subj "/O=AerolVM/CN=AerolVM guard orchestrator" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,digitalSignature,keyCertSign,cRLSign" \
    -addext "extendedKeyUsage=serverAuth,clientAuth" -out /root/guard-subca.csr
  guard_subca_request guard-operator-sub-ca | kubectl --as=system:serviceaccount:aerolvm-system:aerolvm-operator create -f - >/dev/null
  guard_subca_request guard-other-sub-ca | kubectl --as=system:serviceaccount:aerolvm-system:default create -f - >/dev/null
  st=$(guard_wait aerolvm-system cr/guard-operator-sub-ca)
  local crt=""
  for _ in $(seq 1 30); do
    crt=$(kubectl -n aerolvm-system get certificaterequest guard-operator-sub-ca -o jsonpath='{.status.certificate}' 2>/dev/null)
    [ -n "$crt" ] && break
    sleep 2
  done
  if [[ "$st" == Approved* ]] && [ -n "$crt" ]; then
    ok "the operator's sub-CA request: $st"
    say "INFO the signed sub-CA: $(base64 -d <<<"$crt" | openssl x509 -noout -subject -issuer -ext basicConstraints,extendedKeyUsage 2>/dev/null | tr '\n' ' ' | tr -s ' ')"
  else
    bad "the operator's sub-CA request: $st"
  fi
  # Another account, and a Certificate for a CA under the root.
  guard_certificate aerolvm-system guard-stray-ca aerolvm-root true '[]'
  sleep 45
  st=$(guard_verdict aerolvm-system cr/guard-other-sub-ca)
  [ "$st" = pending ] && ok "another account's CA request to the root: unsigned ($st)" || bad "another account's CA request to the root: $st"
  st=$(guard_verdict aerolvm-system guard-stray-ca)
  [ "$st" = pending ] && [ -z "$(kubectl -n aerolvm-system get secret guard-stray-ca -o name 2>/dev/null)" ] &&
    ok "a Certificate for a CA under the root: unsigned ($st)" || bad "a Certificate for a CA under the root: $st"

  # Node certificates from the data-plane CA.
  guard_certificate aerolvm-workers guard-worker aerolvm-data-plane-ca false '["node:guard-worker", "aerolvm-role:worker"]'
  guard_certificate aerolvm-workers guard-worker-ca aerolvm-data-plane-ca true '["node:guard-worker-ca", "aerolvm-role:worker"]'
  guard_certificate outside guard-outside aerolvm-data-plane-ca false '["node:guard-outside", "aerolvm-role:worker"]'
  st=$(guard_wait aerolvm-workers guard-worker)
  [[ "$st" == Approved* ]] && guard_ready aerolvm-workers guard-worker && ok "a worker's certificate: $st" || bad "a worker's certificate: $st"
  st=$(guard_wait aerolvm-workers guard-worker-ca)
  [[ "$st" == Denied* ]] && ok "a CA from the data-plane CA: $st" || bad "a CA from the data-plane CA: $st"
  sleep 30
  st=$(guard_verdict outside guard-outside)
  [ "$st" = pending ] && ok "node names from another namespace: unsigned ($st)" || bad "node names from another namespace: $st"

  # The operator webhook's own CA and serving certificate, named as the
  # chart names them for release aerolvm (charts/aerolvm/templates/operator.yaml).
  kubectl -n aerolvm-system apply -f - >/dev/null <<'YAML'
apiVersion: cert-manager.io/v1
kind: Issuer
metadata: { name: aerolvm-operator-selfsigned }
spec: { selfSigned: {} }
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: { name: aerolvm-operator-ca }
spec:
  isCA: true
  commonName: aerolvm-operator-ca
  secretName: aerolvm-operator-ca
  duration: 87600h
  privateKey: { algorithm: ECDSA, size: 256 }
  issuerRef: { name: aerolvm-operator-selfsigned, kind: Issuer }
---
apiVersion: cert-manager.io/v1
kind: Issuer
metadata: { name: aerolvm-operator-ca }
spec: { ca: { secretName: aerolvm-operator-ca } }
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: { name: aerolvm-operator-webhook }
spec:
  secretName: aerolvm-operator-webhook
  dnsNames:
    - aerolvm-operator.aerolvm-system.svc
    - aerolvm-operator.aerolvm-system.svc.cluster.local
  issuerRef: { name: aerolvm-operator-ca, kind: Issuer }
YAML
  guard_ready aerolvm-system aerolvm-operator-ca && guard_ready aerolvm-system aerolvm-operator-webhook &&
    ok "the operator webhook's CA and certificate: $(guard_verdict aerolvm-system aerolvm-operator-webhook)" ||
    bad "the operator webhook's certificates: CA $(guard_verdict aerolvm-system aerolvm-operator-ca), webhook $(guard_verdict aerolvm-system aerolvm-operator-webhook)"

  # A trial CA's renewal waits for a person (cmctl approve).
  local before after
  before=$(kubectl -n cert-manager get secret aerolvm-data-plane-ca -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -serial)
  kubectl -n cert-manager patch certificate aerolvm-data-plane-ca --subresource=status --type=json \
    -p '[{"op":"add","path":"/status/conditions/-","value":{"type":"Issuing","status":"True","reason":"ManuallyTriggered","message":"guard proof","lastTransitionTime":"'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'"}}]' >/dev/null
  sleep 45
  st=$(guard_verdict cert-manager aerolvm-data-plane-ca)
  after=$(kubectl -n cert-manager get secret aerolvm-data-plane-ca -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -serial)
  [ "$st" = pending ] && [ "$before" = "$after" ] && ok "a trial CA's renewal waits for a person ($st)" || bad "a trial CA's renewal: $st, serial $before -> $after"

  [ "$pass" = 1 ] && say "RESULT PASS: the managed stack's issuer guard" || say "RESULT FAIL: the managed stack's issuer guard"
}
