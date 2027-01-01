package main

import (
	"fmt"
	"strings"
)

// The objects `aerolvm k8s install --managed` writes, as YAML. They were
// the EKS stack's installer script (packaging/eks/aerolvm-eks.yaml,
// managed_setup and managed_finish) and are now its only copy: the stack
// runs this command, so a cluster the stack does not build gets the same
// objects, byte for byte.

// The pinned downloads. Bump a version and its checksum together. The
// checksums are vars so a test build can point them at stub files
// (-ldflags -X); a release build never does.
const (
	k8sCertManagerVersion        = "v1.21.3"
	k8sApproverPolicyVersion     = "v0.29.0"
	k8sApproverPolicyImageDigest = "sha256:b516dba9e41d8e29957fa8f16479fb109741f7d3f418ef6aa2b47221dfdd5ef3"
	k8sApproverPolicyChartRef    = "oci://quay.io/jetstack/charts/cert-manager-approver-policy"
)

var (
	k8sCertManagerSHA256     = "c04a51295adda2b1a775146751f973e787190778c7f35180861d9678876e5c74"
	k8sApproverPolicySHA256  = "26ed4380e709a6e0ef87bd9a5e4633806f66bc39896977143be17e2e4aa9d766"
	k8sCertManagerURL        = "https://github.com/cert-manager/cert-manager/releases/download/" + k8sCertManagerVersion + "/cert-manager.yaml"
	k8sCertManagerApprovalOn = "          - --max-concurrent-challenges=60"
)

// k8sCertManagerApprovalOff is the controller argument that turns off
// cert-manager's own approval of certificate requests, so approver-policy
// approves by policy alone (the issuer guard).
const k8sCertManagerApprovalOff = "          - --controllers=*,-certificaterequests-approver"

// k8sCertManagerMin is the oldest cert-manager the install takes as it
// is: approver-policy v0.29 and the operator's Certificates need its v1
// API with the CertificateRequest approval conditions.
const k8sCertManagerMin = "v1.15.0"

// k8sApprovalOff puts the approval flag after the controller's last
// argument. The pinned manifest has that line once; any other count is
// refused, so a changed manifest cannot leave approval on.
func k8sApprovalOff(manifest []byte) ([]byte, error) {
	lines := strings.Split(string(manifest), "\n")
	out := make([]string, 0, len(lines)+1)
	found := 0
	for _, l := range lines {
		out = append(out, l)
		if l == k8sCertManagerApprovalOn {
			out = append(out, k8sCertManagerApprovalOff)
			found++
		}
	}
	if found != 1 {
		return nil, fmt.Errorf("the cert-manager manifest has %q %d times, not once: its approval cannot be turned off", strings.TrimSpace(k8sCertManagerApprovalOn), found)
	}
	return []byte(strings.Join(out, "\n")), nil
}

// k8sApproverPolicyValues lets approver-policy approve for the cell's own
// issuers alone, so a policy written later for any other issuer approves
// nothing. With an edge, its Issuer too.
func k8sApproverPolicyValues(ns string, root, dp k8sIssuerRef, edge bool) string {
	v := fmt.Sprintf(`image:
  digest: %s
app:
  approveSignerNames:
    - %s
    - %s
    - issuers.cert-manager.io/%[4]s.aerolvm-operator-selfsigned
    - issuers.cert-manager.io/%[4]s.aerolvm-operator-ca
`, k8sApproverPolicyImageDigest, root.signer(ns), dp.signer(ns), ns)
	if edge {
		v += fmt.Sprintf("    - issuers.cert-manager.io/%s.aerolvm-edge\n", ns)
	}
	return v
}

// k8sApprovalPolicies are the cell's CertificateRequestPolicies and who
// may use them. The orchestrator's sub-CA, as the operator asks for it: a
// CA with organization AerolVM, for at most the operator's sub-CA
// lifetime; its path length and extended key usage are checked by the
// operator before it asks (pkg/enrollwire), and approver-policy has no
// field for them. The gateways' and workers' certificates, which the
// operator makes in the cell's two namespaces (charts/aerolvm/examples/
// approver-policy-external-ca.yaml, less a server's names: a remote cell
// runs none). The operator webhook's own CA and serving certificate: the
// chart's issuerRef names no group, and a request copies it, so those
// select by kind and name alone.
// cert-manager makes the requests for the gateways', workers' and
// webhook's Certificates, so its controller's account (cmNS/cmAccount,
// where it runs) is the requester those policies are bound to: bound to
// another account, approver-policy approves none of them.
func k8sApprovalPolicies(ns, workerNS string, root, dp k8sIssuerRef, cmNS, cmAccount string) string {
	return fmt.Sprintf(`apiVersion: policy.cert-manager.io/v1alpha1
kind: CertificateRequestPolicy
metadata: { name: aerolvm-operator-sub-ca }
spec:
  allowed:
    isCA: true
    commonName: { value: "*", required: true }
    subject:
      organizations: { values: [AerolVM], required: true }
    usages: ["cert sign", "crl sign", "digital signature", "server auth", "client auth"]
  constraints:
    maxDuration: 8760h
  selector:
    issuerRef: { name: %[3]s, kind: %[5]s, group: cert-manager.io }
    namespace: { matchNames: [%[1]s] }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: aerolvm-operator-sub-ca, namespace: %[1]s }
rules:
  - apiGroups: [policy.cert-manager.io]
    resources: [certificaterequestpolicies]
    verbs: [use]
    resourceNames: [aerolvm-operator-sub-ca]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: aerolvm-operator-sub-ca, namespace: %[1]s }
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: Role, name: aerolvm-operator-sub-ca }
subjects:
  - { kind: ServiceAccount, name: aerolvm-operator, namespace: %[1]s }
---
apiVersion: policy.cert-manager.io/v1alpha1
kind: CertificateRequestPolicy
metadata: { name: aerolvm-nodes }
spec:
  allowed:
    commonName: { value: "*", required: true }
    dnsNames: { values: [aerolvm-cluster-node], required: true }
    uris: { values: ["node:*", "aerolvm-role:ingress", "aerolvm-role:worker"], required: true }
    usages: ["digital signature", "server auth", "client auth"]
  constraints:
    privateKey: { algorithm: ECDSA }
  selector:
    issuerRef: { name: %[4]s, kind: %[6]s, group: cert-manager.io }
    namespace: { matchNames: [%[1]s, %[2]s] }
---
apiVersion: policy.cert-manager.io/v1alpha1
kind: CertificateRequestPolicy
metadata: { name: aerolvm-operator-webhook-ca }
spec:
  allowed:
    isCA: true
    commonName: { value: aerolvm-operator-ca, required: true }
    usages: ["digital signature", "key encipherment", "cert sign"]
  selector:
    issuerRef: { name: aerolvm-operator-selfsigned, kind: Issuer }
    namespace: { matchNames: [%[1]s] }
---
apiVersion: policy.cert-manager.io/v1alpha1
kind: CertificateRequestPolicy
metadata: { name: aerolvm-operator-webhook }
spec:
  allowed:
    dnsNames:
      values: [aerolvm-operator.%[1]s.svc, aerolvm-operator.%[1]s.svc.cluster.local]
      required: true
    usages: ["digital signature", "key encipherment"]
  selector:
    issuerRef: { name: aerolvm-operator-ca, kind: Issuer }
    namespace: { matchNames: [%[1]s] }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: aerolvm-cert-manager-policies }
rules:
  - apiGroups: [policy.cert-manager.io]
    resources: [certificaterequestpolicies]
    verbs: [use]
    resourceNames: [aerolvm-nodes, aerolvm-operator-webhook-ca, aerolvm-operator-webhook]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: aerolvm-cert-manager-policies }
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: aerolvm-cert-manager-policies }
subjects:
  - { kind: ServiceAccount, name: %[8]s, namespace: %[7]s }
`, ns, workerNS, root.name, dp.name, root.kind, dp.kind, cmNS, cmAccount)
}

// k8sEdgeApprovalPolicy is the edge certificate's policy
// (charts/aerolvm/templates/certificate.yaml): the cell's domain and the
// names under it, for a server, and no CA. cert-manager asks for it,
// as cmNS/cmAccount.
func k8sEdgeApprovalPolicy(ns, domain, cmNS, cmAccount string) string {
	return fmt.Sprintf(`---
apiVersion: policy.cert-manager.io/v1alpha1
kind: CertificateRequestPolicy
metadata: { name: aerolvm-edge }
spec:
  allowed:
    isCA: false
    dnsNames: { values: ["%[2]s", "*.%[2]s"], required: true }
    usages: ["digital signature", "key encipherment", "server auth"]
  selector:
    issuerRef: { name: aerolvm-edge, kind: Issuer, group: cert-manager.io }
    namespace: { matchNames: [%[1]s] }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: aerolvm-edge-policy, namespace: %[1]s }
rules:
  - apiGroups: [policy.cert-manager.io]
    resources: [certificaterequestpolicies]
    verbs: [use]
    resourceNames: [aerolvm-edge]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: aerolvm-edge-policy, namespace: %[1]s }
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: Role, name: aerolvm-edge-policy }
subjects:
  - { kind: ServiceAccount, name: %[4]s, namespace: %[3]s }
`, ns, domain, cmNS, cmAccount)
}

// k8sNewCAs is the cell's own root and data-plane CAs as installs before
// v0.8.3 made them, the root through cert-manager: a self-signed root
// that signs the data-plane CA (the gateways' and workers' certificates)
// and, through the operator, the orchestrator's sub-CA. Neither key may
// change at a renewal (rotationPolicy Never): the cell's id is the root
// key's hash, and rolePins.dataPlane pins the data-plane CA's key. A cell
// whose root cert-manager made keeps this, so cert-manager keeps
// renewing it; a new cell's root the install makes itself, with a path
// length (k8sRootCert, #2783), and gets only k8sCAIssuers.
func k8sNewCAs(name, caNS string) string {
	return fmt.Sprintf(`apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata: { name: aerolvm-selfsigned }
spec: { selfSigned: {} }
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: { name: aerolvm-root, namespace: %[2]s }
spec:
  isCA: true
  commonName: AerolVM %[1]s root
  secretName: aerolvm-root-ca
  duration: 87600h
  privateKey: { algorithm: ECDSA, size: 384, rotationPolicy: Never }
  issuerRef: { kind: ClusterIssuer, name: aerolvm-selfsigned }
---
`, name, caNS) + k8sCAIssuers(name, caNS)
}

// k8sCAIssuers is the ClusterIssuer on the root's Secret (aerolvm-root-ca),
// and the data-plane CA it signs with its own ClusterIssuer.
func k8sCAIssuers(name, caNS string) string {
	return fmt.Sprintf(`apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata: { name: aerolvm-root }
spec: { ca: { secretName: aerolvm-root-ca } }
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: { name: aerolvm-data-plane-ca, namespace: %[2]s }
spec:
  isCA: true
  commonName: AerolVM %[1]s data plane
  secretName: aerolvm-data-plane-ca
  duration: 43800h
  privateKey: { algorithm: ECDSA, size: 256, rotationPolicy: Never }
  issuerRef: { kind: ClusterIssuer, name: aerolvm-root }
---
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata: { name: aerolvm-data-plane-ca }
spec: { ca: { secretName: aerolvm-data-plane-ca } }
`, name, caNS)
}

// k8sRingPodName is the pod that wraps a new data ring.
const k8sRingPodName = "aerolvm-ring-wrap"

// k8sRingWrapPod makes a new ring, wraps it with the cell's key store and
// hands back only the wrapped file, in its termination message. The plain
// ring never leaves the pod, and the installer holds no right on the key.
// With AWS KMS it runs under the workers' account (the IRSA role the key
// trusts); with Vault it reads the token from its Secret, which lives in
// the cell's namespace, so it runs there. env is the key store's settings.
func k8sRingWrapPod(ns, serviceAccount, image string, env [][2]string, tokenSecret, caSecret string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `apiVersion: v1
kind: Pod
metadata:
  name: %s
  namespace: %s
  labels: { app.kubernetes.io/name: aerolvm-ring-wrap }
spec:
  restartPolicy: Never
`, k8sRingPodName, ns)
	if serviceAccount != "" {
		fmt.Fprintf(&b, "  serviceAccountName: %s\n", serviceAccount)
	}
	fmt.Fprintf(&b, `  automountServiceAccountToken: false
  enableServiceLinks: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
    fsGroup: 65532
    seccompProfile: { type: RuntimeDefault }
  containers:
    - name: wrap
      image: %s
      command: [sh, -c, 'sandboxd key wrap --generate && cat /ring/wrapped >/dev/termination-log']
      env:
        - { name: SB_CREDENTIAL_KEY_CUSTODY, value: wrapped }
        - { name: SB_CREDENTIAL_ENCRYPTION_KEY_WRAPPED_PATH, value: /ring/wrapped }
`, image)
	for _, kv := range env {
		fmt.Fprintf(&b, "        - { name: %s, value: %s }\n", kv[0], k8sYAMLString(kv[1]))
	}
	if tokenSecret != "" {
		b.WriteString("        - { name: SB_SECRET_VAULT_TOKEN_FILE, value: /vault/token }\n")
	}
	if caSecret != "" {
		b.WriteString("        - { name: SB_SECRET_VAULT_CACERT, value: /vault-ca/ca.crt }\n")
	}
	b.WriteString(`      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: { drop: [ALL] }
      resources:
        requests: { cpu: 50m, memory: 64Mi }
        limits: { memory: 256Mi }
`)
	mounts, vols := []string{"{ name: ring, mountPath: /ring }"}, []string{"{ name: ring, emptyDir: { medium: Memory } }"}
	if tokenSecret != "" {
		mounts = append(mounts, "{ name: vault-token, mountPath: /vault, readOnly: true }")
		vols = append(vols, "{ name: vault-token, secret: { secretName: "+tokenSecret+" } }")
	}
	if caSecret != "" {
		mounts = append(mounts, "{ name: vault-ca, mountPath: /vault-ca, readOnly: true }")
		vols = append(vols, "{ name: vault-ca, secret: { secretName: "+caSecret+" } }")
	}
	fmt.Fprintf(&b, "      volumeMounts: [%s]\n", strings.Join(mounts, ", "))
	b.WriteString("      terminationMessagePolicy: FallbackToLogsOnError\n")
	fmt.Fprintf(&b, "  volumes: [%s]\n", strings.Join(vols, ", "))
	return b.String()
}
