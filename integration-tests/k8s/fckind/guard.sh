#!/bin/bash
# guard.sh: a managed cell's issuer guard, live on kind. userdata.sh
# sources it for AEROL_FCKIND_PROOF=guard, before any image build: the
# guard needs only cert-manager and approver-policy.
#
# proof_guard takes every object of the guard from aerolvm k8s install
# --managed (the command the EKS stack and every other Kubernetes run),
# built from this tree: the cert-manager manifest with its own approval
# off, approver-policy's values, the cell's approval policies and its
# trial CAs, as the install's dry run on the kind cluster prints and
# writes them. Then, on a kind cluster with the cert-manager release the
# CLI pins:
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

# guard_pin prints a pin of the CLI's (cmd/aerolvm/k8s_install_manifests.go).
guard_pin() { # <Go name>
  sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*\"\([^\"]*\)\".*/\1/p" cmd/aerolvm/k8s_install_manifests.go | head -n 1
}

# guard_block prints the manifest of the plan's first "kubectl ... <<EOF"
# write whose body has the line it is given, less its EOF line.
guard_block() { # <plan> <line>
  awk -v want="$2" '/^would run: kubectl .* <<EOF$/ { b = ""; p = 1; next }
       p && $0 == "EOF" { if (has) { printf "%s", b; exit } p = 0; has = 0; next }
       p { b = b $0 "\n"; if ($0 == want) has = 1 }' "$1"
}

# guard_file prints a file the plan says it would write, up to its next
# "would" line.
guard_file() { # <plan> <path>
  awk -v f="would write $2:" '$0 == f { p = 1; next } p && /^would / { exit } p' "$1"
}

# guard_plan builds the CLI and has its install print, as a dry run on the
# kind cluster, what it would make: the plan in /root/guard-plan.txt and
# cert-manager with its approval off in /root/guard-install. The addresses
# and the token are made up: a dry run sends nothing anywhere.
guard_plan() {
  go build -o /root/aerolvm ./cmd/aerolvm || return 1
  printf 'aet_guard-proof-token\n' >/root/guard-token
  /root/aerolvm k8s install --managed --dry-run --kube-context kind-guard --chart ./charts/aerolvm \
    --api-url https://api.guard.example --join-url https://join.guard.example --endpoints link.guard.example:443 \
    --enroll-url https://enroll.guard.example --enrollment-token-file /root/guard-token --cell-name guard \
    --key-store awskms --kms-key-arn arn:aws:kms:us-east-1:111122223333:key/guard --aws-region us-east-1 \
    --kms-role-arn arn:aws:iam::111122223333:role/guard --label-zone guard --work-dir /root/guard-install \
    --no-preflight >/root/guard-plan.txt 2>/root/guard-plan.err || return 1
  [ -s /root/guard-install/cert-manager.yaml ] && [ -n "$(guard_block /root/guard-plan.txt 'kind: CertificateRequestPolicy')" ]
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

# guard_root makes the cell's root as aerolvm k8s install does (makeRoot,
# #2783/#2799): an ECDSA P-384 self-signed CA with path length 1, for 10
# years, created once as Secret cert-manager/aerolvm-root-ca (tls.crt,
# tls.key, ca.crt). The install's dry run only says it would; the plan
# holds no root Certificate for cert-manager to make.
guard_root() {
  local d=/root/guard-root
  mkdir -p "$d" && chmod 700 "$d"
  openssl ecparam -name secp384r1 -genkey -noout -out "$d/tls.key"
  openssl req -x509 -new -key "$d/tls.key" -days 3650 -subj "/CN=AerolVM guard root" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:1" -addext "keyUsage=critical,keyCertSign,cRLSign,digitalSignature" \
    -out "$d/tls.crt"
  # With the label the install writes (k8sRootLabel), which aerolvm k8s
  # root renew wants: the live object is the install's own (#2807).
  kubectl -n cert-manager create secret generic aerolvm-root-ca --type=kubernetes.io/tls \
    --from-file=tls.crt="$d/tls.crt" --from-file=tls.key="$d/tls.key" --from-file=ca.crt="$d/tls.crt" --dry-run=client -o yaml |
    kubectl label --local -f - app.kubernetes.io/managed-by=aerolvm-install -o yaml |
    kubectl create -f - >/dev/null
}

# guard_approve approves a trial CA's request once, as the install does
# (approveTrialCA): only while it has no verdict.
guard_approve() { # <certificate>
  local cr cond
  cond='{"type":"Approved","status":"True","reason":"AerolvmInstaller","message":"aerolvm k8s install approves this CA once","lastTransitionTime":"'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'"}'
  for _ in $(seq 1 60); do
    guard_ready cert-manager "$1" && return 0
    for cr in $(kubectl -n cert-manager get certificaterequests -o jsonpath='{range .items[*]}{.metadata.name} {.metadata.annotations.cert-manager\.io/certificate-name} {.status.conditions[?(@.type=="Approved")].status}{.status.conditions[?(@.type=="Denied")].status}{"\n"}{end}' |
      awk -v c="$1" '$2 == c && NF == 2 {print $1}'); do
      kubectl -n cert-manager patch certificaterequest "$cr" --subresource=status --type=json \
        -p "[{\"op\":\"add\",\"path\":\"/status/conditions/-\",\"value\":$cond}]" >/dev/null 2>&1 ||
        kubectl -n cert-manager patch certificaterequest "$cr" --subresource=status --type=json \
          -p "[{\"op\":\"add\",\"path\":\"/status/conditions\",\"value\":[$cond]}]" >/dev/null || true
    done
    sleep 5
  done
  return 1
}

proof_guard() {
  local pass=1 st rc plan=/root/guard-plan.txt
  ok() { say "OK $*"; }
  bad() { say "BAD $*"; pass=0; }
  local CERT_MANAGER_VERSION APPROVER_POLICY_VERSION APPROVER_POLICY_SHA256 APPROVER_POLICY_IMAGE_DIGEST
  CERT_MANAGER_VERSION=$(guard_pin k8sCertManagerVersion)
  APPROVER_POLICY_VERSION=$(guard_pin k8sApproverPolicyVersion)
  APPROVER_POLICY_SHA256=$(guard_pin k8sApproverPolicySHA256)
  APPROVER_POLICY_IMAGE_DIGEST=$(guard_pin k8sApproverPolicyImageDigest)
  [ -n "$CERT_MANAGER_VERSION" ] && [ -n "$APPROVER_POLICY_VERSION" ] && [ -n "$APPROVER_POLICY_SHA256" ] && [ -n "$APPROVER_POLICY_IMAGE_DIGEST" ] ||
    { say "RESULT FAIL: guard: the CLI's pins"; return; }
  say "the install's guard: cert-manager $CERT_MANAGER_VERSION, approver-policy $APPROVER_POLICY_VERSION"
  kind create cluster --name guard --wait 3m >/root/kind.log 2>&1 ||
    { say "RESULT FAIL: guard: kind did not start"; tail -5 /root/kind.log | sed 's/^/FCK   /'; return; }
  guard_plan || { say "RESULT FAIL: guard: aerolvm k8s install --dry-run"; tail -5 /root/guard-plan.err | sed 's/^/FCK   /'; return; }
  # The install's own objects, applied as it applies them.
  (
    set -e
    kubectl apply --server-side --force-conflicts -f /root/guard-install/cert-manager.yaml >/dev/null
    kubectl -n cert-manager wait --for=condition=Available deployment --all --timeout=5m >/dev/null
  ) >/root/guard-cm.log 2>&1
  rc=$?
  [ "$rc" = 0 ] || { say "RESULT FAIL: guard: cert-manager"; tail -5 /root/guard-cm.log | sed 's/^/FCK   /'; return; }
  st=$(kubectl -n cert-manager get deployment cert-manager -o jsonpath='{.spec.template.spec.containers[0].args}')
  [[ "$st" == *'"--controllers=*,-certificaterequests-approver"'* ]] && ok "cert-manager runs with its own approval off" || bad "cert-manager's args: $st"
  for ns in aerolvm-system aerolvm-workers outside; do kubectl create namespace "$ns" >/dev/null; done
  (
    set -e
    chart="/root/guard-install/cert-manager-approver-policy-${APPROVER_POLICY_VERSION}.tgz"
    helm pull oci://quay.io/jetstack/charts/cert-manager-approver-policy --version "$APPROVER_POLICY_VERSION" -d /root/guard-install
    echo "$APPROVER_POLICY_SHA256  $chart" | sha256sum --check --quiet --strict -
    guard_file "$plan" /root/guard-install/values-approver-policy.yaml >/root/guard-install/values-approver-policy.yaml
    helm upgrade --install cert-manager-approver-policy "$chart" --namespace cert-manager \
      -f /root/guard-install/values-approver-policy.yaml --wait --timeout 5m
    for _ in $(seq 1 12); do
      guard_block "$plan" 'kind: CertificateRequestPolicy' | kubectl apply -f - >/dev/null && exit 0
      sleep 5
    done
    exit 1
  ) >/root/guard-ap.log 2>&1
  rc=$?
  [ "$rc" = 0 ] || { say "RESULT FAIL: guard: approver-policy"; tail -5 /root/guard-ap.log | sed 's/^/FCK   /'; return; }
  st=$(kubectl get certificaterequestpolicies -o jsonpath='{range .items[*]}{.metadata.name}={.status.conditions[?(@.type=="Ready")].status} {end}')
  [[ "$st" != *=False* && "$st" != *"= "* ]] && ok "approver-policy $APPROVER_POLICY_VERSION, policies $st" || bad "policies not ready: $st"
  st=$(kubectl -n cert-manager get deployment cert-manager-approver-policy -o jsonpath='{.spec.template.spec.containers[0].image}')
  [[ "$st" == *"@$APPROVER_POLICY_IMAGE_DIGEST" ]] && ok "approver-policy's image by digest" || bad "approver-policy's image: $st"

  # The CAs: the root as the install makes it (guard_root), then the CA
  # issuers. No policy lets cert-manager's account get a CA, so the
  # data-plane CA's request waits until the installer approves it.
  guard_root
  guard_block "$plan" 'kind: ClusterIssuer' | kubectl apply -f - >/dev/null
  sleep 30
  st=$(guard_verdict cert-manager aerolvm-data-plane-ca)
  [ "$st" = pending ] && ok "the data-plane CA's request waits for the installer" || bad "the data-plane CA's request before the installer: $st"
  ( set -e; guard_approve aerolvm-data-plane-ca ) >/root/guard-trial.log 2>&1
  rc=$?
  if [ "$rc" = 0 ] && guard_ready cert-manager aerolvm-data-plane-ca; then
    ok "the data-plane CA, after the installer's approval: $(guard_verdict cert-manager aerolvm-data-plane-ca)"
  else
    bad "the data-plane CA was not issued"; tail -5 /root/guard-trial.log | sed 's/^/FCK   /'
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

  [ "$pass" = 1 ] && say "RESULT PASS: the managed cell's issuer guard (aerolvm k8s install)" || say "RESULT FAIL: the managed cell's issuer guard (aerolvm k8s install)"
}
