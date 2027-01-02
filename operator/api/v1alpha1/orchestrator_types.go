package v1alpha1

import corev1 "k8s.io/api/core/v1"

// OrchestratorSpec says where a cell's orchestrator (its Raft servers)
// runs, for BYOC (plans/managed-sandbox-plane.md Phase 2 items 2 and 3):
// Aerol runs the orchestrator, and the customer's cluster runs the
// gateways and workers, which may only open connections out on 443.
//
//	           Aerol's cluster                    customer's cluster
//	AerolCluster{orchestrator.controlOnly}   AerolCluster{orchestrator.remote}
//	  servers + link listener  ◄── link ───    gateways (hold the link)
//	  no gateways, no workers                  workers (reach it through
//	                                           a gateway)
//
// Unset: the cell runs its own servers, as before. Set it before the
// cell starts; it cannot change after.
type OrchestratorSpec struct {
	// Remote: this cell's orchestrator runs elsewhere. The operator runs
	// no servers here; it mints join tokens on the remote cell with the
	// enrollment credential and never starts or rolls back an upgrade
	// (the remote cell does). servers.count must be 0.
	// +optional
	Remote *RemoteOrchestratorSpec `json:"remote,omitempty"`
	// ControlOnly: this cell is only an orchestrator, for gateways and
	// workers in another cluster. Its servers listen for links and serve
	// no sandbox route; gateways.minReplicas must be 0 and workerPools
	// empty.
	// +optional
	ControlOnly *ControlOnlySpec `json:"controlOnly,omitempty"`
}

// RemoteOrchestratorSpec is where the remote orchestrator is, and how
// this cell's operator is known to it.
type RemoteOrchestratorSpec struct {
	// APIURL is the remote cell's API, which the operator calls for join
	// tokens, members and rollout reads. https://, or http:// with the
	// AerolCluster annotation aerolvm.io/insecure-orchestrator-api set to
	// "true" (a lab on one machine only: the enrollment credential would
	// cross the network in the clear).
	// +kubebuilder:validation:Pattern=`^https?://[^\s/]+(/.*)?$`
	APIURL string `json:"apiURL"`
	// JoinURL is the remote cell's join listener as reached from this
	// cluster, such as https://join.cell-1.example:443. The servers name
	// only their own in-cluster addresses, which nothing here can reach.
	// A join checks the server by the cell's CA, not by this name, so
	// whatever is in front must pass TLS through.
	// +kubebuilder:validation:Pattern=`^https://[^\s/]+/?$`
	JoinURL string `json:"joinURL"`
	// Endpoints are the remote cell's link addresses, host:port, which
	// the gateways dial (their orchestrator file). A change reaches
	// running gateways without a restart.
	// +kubebuilder:validation:MinItems=1
	Endpoints []string `json:"endpoints"`
	// CABundleSecret names a Secret in this namespace whose key "ca.crt"
	// is the PEM bundle the operator trusts APIURL by. Empty: the
	// operator's system roots.
	// +optional
	CABundleSecret *corev1.LocalObjectReference `json:"caBundleSecret,omitempty"`
	// EnrollmentSecret names a Secret in this namespace whose key "token"
	// is the operator's credential on the remote cell: the lab's and the
	// manual path. Set it, or enrollmentTokenSecret, not both.
	// +optional
	EnrollmentSecret corev1.LocalObjectReference `json:"enrollmentSecret,omitempty"`
	// EnrollmentTokenSecret names a Secret in this namespace whose key
	// "token" is the one-time enrollment token Aerol gives you. The
	// operator trades it at enrollURL (pkg/enrollwire): it has your root
	// sign the orchestrator's sub-CA (through subCAIssuerRef, or a
	// person), hands it back, and gets the enrollment credential, which
	// it keeps in the Secret <cluster>-enrollment: keep that Secret, as
	// the token cannot be traded twice. The token is spent at the cell's
	// first link; after that the operator trades no token, reads this
	// Secret only to say once that a new token there changes nothing,
	// and the Secret may be deleted. With it,
	// security.externalCA.rolePins.orchestrator may be empty: the
	// operator pins the sub-CA it had signed (Secret
	// <cluster>-orchestrator-sub-ca).
	// +optional
	EnrollmentTokenSecret *corev1.LocalObjectReference `json:"enrollmentTokenSecret,omitempty"`
	// EnrollURL is the enrollment service the token is traded at,
	// https:// only, checked against the operator's system roots.
	// Required with enrollmentTokenSecret.
	// +kubebuilder:validation:Pattern=`^https://[^\s/]+(/.*)?$`
	// +optional
	EnrollURL string `json:"enrollURL,omitempty"`
	// DataPlaneCASecret names a Secret in this namespace whose key
	// "ca.crt" is PEM: the CA that signs this cell's gateways and workers
	// (security.externalCA.issuerRef's CA) first, then every CA above it,
	// your root last. Public certificates only. The operator sends them
	// with the signed sub-CA: the root becomes the cell's trust anchor
	// and the first CA its dataPlane role pin, which must be in
	// security.externalCA.rolePins.dataPlane. Required with
	// enrollmentTokenSecret.
	// +optional
	DataPlaneCASecret *corev1.LocalObjectReference `json:"dataPlaneCASecret,omitempty"`
	// DataRing is the data plane's key ring (plans/managed-sandbox-plane.md
	// Phase 4a): it seals the customer's data on the gateways and workers,
	// and the orchestrator never holds it, so a remote join's answer
	// carries no key ring. Required, unless the AerolCluster annotation
	// aerolvm.io/insecure-data-ring is "true" (a lab only: the operator
	// then makes a plain key, with no key store).
	// +optional
	DataRing *DataRingSpec `json:"dataRing,omitempty"`
	// SubCAIssuerRef is a cert-manager Issuer in this namespace, or a
	// ClusterIssuer, that your root signs CA certificates with. When the
	// remote cell asks to renew the sub-CA your root signed for Aerol's
	// orchestrator (60 days before it runs out, on the same key), the
	// operator asks this issuer for the new certificate and hands it in,
	// if it is no wider than the one it replaces. Empty, or when the
	// issuer refuses or cannot keep the limits: the operator puts the
	// request in the Secret <cluster>-sub-ca-renewal and a Warning event
	// says what to sign.
	// +optional
	SubCAIssuerRef *IssuerRef `json:"subCAIssuerRef,omitempty"`
}

// DataRingSpec is where a remote cell's data ring and its key store
// settings are. The Secrets are in this namespace. The gateways and
// workers never read them directly: the operator copies them into Secrets
// of its own (<cell>-node-data-ring, <cell>-node-key-store) in each
// namespace the nodes run in, and only while the ring is the one the cell
// started with (status.dataRing).
type DataRingSpec struct {
	// WrappedKeySecret names a Secret whose key "wrapped" is the data ring
	// wrapped by the customer's key store: made once with
	// `sandboxd key wrap --generate --seed` and the key store settings
	// below, and never sent to the orchestrator.
	WrappedKeySecret corev1.LocalObjectReference `json:"wrappedKeySecret"`
	// KeyStoreSecret names a Secret whose keys are the key store's
	// settings, given to the gateways and workers as environment:
	// SB_SECRET_PROVIDER and its own SB_SECRET_* settings, such as
	// SB_SECRET_AWS_KMS_KEY_ID or SB_SECRET_VAULT_ADDR, and AWS_* settings
	// such as AWS_REGION. Settings only: a credential there (VAULT_TOKEN,
	// AWS_SECRET_ACCESS_KEY, any other key) is refused, because it would
	// land in the node's environment. Only the gateways' and workers'
	// identity may unwrap with the key.
	KeyStoreSecret corev1.LocalObjectReference `json:"keyStoreSecret"`
	// Provider is the key store that wraps the ring: awskms (default) or
	// vault, and keyStoreSecret's SB_SECRET_PROVIDER must be the same.
	// pkcs11 is refused for now: sandboxd would need the vendor's PKCS#11
	// module in its image and a PIN file, which the operator cannot give.
	// +optional
	Provider string `json:"provider,omitempty"`
	// VaultTokenSecret names a Secret whose key "token" is the Vault token,
	// for provider vault. Only the setup container mounts it, and writes it
	// owner-only to the file sandboxd reads (SB_SECRET_VAULT_TOKEN_FILE);
	// the sandboxd container never mounts it. Setup copies it at each pod
	// start, so use a token that outlives the pods, or none: without it,
	// SB_SECRET_VAULT_ADDR in keyStoreSecret points at a Vault Agent proxy
	// that adds the token itself.
	// +optional
	VaultTokenSecret *corev1.LocalObjectReference `json:"vaultTokenSecret,omitempty"`
	// VaultCASecret names a Secret whose key "ca.crt" is the CA bundle
	// (PEM) the gateways and workers trust the Vault server by, for
	// provider vault: a Vault with a private or a dev CA. Setup copies it
	// to the file sandboxd reads (SB_SECRET_VAULT_CACERT) at each pod
	// start, so keyStoreSecret must not set SB_SECRET_VAULT_CACERT too.
	// Without it, sandboxd trusts the Vault server by the system roots.
	// +optional
	VaultCASecret *corev1.LocalObjectReference `json:"vaultCASecret,omitempty"`
	// RewrapGeneration, raised, rewraps the data ring under the key
	// store's newest key version, or under the key keyStoreSecret names
	// now (plans/managed-sandbox-plane.md 4a.1). A move to another AWS KMS
	// key lists both keys in keyStoreSecret's
	// SB_SECRET_AWS_KMS_DECRYPT_KEY_IDS before it names the new one, and
	// the old key is disabled only once every pod has the new file and,
	// one hourly sweep after the last pod moved to the new key,
	// aerolvm_key_rows_stale is 0 on every gateway and worker.
	// The operator runs one Job, under the workers' service account and
	// with no Kubernetes API rights, that hands back the new file; the
	// operator checks it is the same ring and writes it to
	// wrappedKeySecret, keeping the old file as "wrapped.prev". The
	// gateways and workers take it within one key re-check, with no
	// restart. status.dataRing.rewrap shows how many have it. Retire the
	// old key version only when all of them do and aerolvm_key_rows_stale
	// is 0 on every gateway and worker: each cluster secret row wraps its
	// own data key under the key store too, and the hourly sweep moves
	// those rows, not this Job. The gateways and workers never rewrap the
	// operator's file themselves.
	// +optional
	// +kubebuilder:validation:Minimum=0
	RewrapGeneration int64 `json:"rewrapGeneration,omitempty"`
}

// EnrollmentStatus is where a remote cell's enrollment stands, as the
// enrollment service last answered (pkg/enrollwire).
type EnrollmentStatus struct {
	// State is the enrollment's state: Reserved, CSRHandedOut,
	// SignedSubCABack, CellStarting or Linked.
	// +optional
	State string `json:"state,omitempty"`
	// OrchestratorPin is the role pin of the sub-CA the operator had your
	// root sign: the key hash of the certificate in the Secret
	// <cluster>-orchestrator-sub-ca. The operator adds it to
	// security.externalCA.rolePins.orchestrator on every node.
	// +optional
	OrchestratorPin string `json:"orchestratorPin,omitempty"`
}

// DataRingStatus names the data ring a remote cell started with, and the
// state of it the gateways and workers hold.
type DataRingStatus struct {
	// Kind is Wrapped (the customer's key store) or Insecure (a lab's
	// plain ring).
	Kind string `json:"kind"`
	// Fingerprint names the ring itself: a hash of its first key's check
	// value. It stays the same through a rewrap and a key rotation, and
	// differs for a ring made again.
	Fingerprint string `json:"fingerprint"`
	// WrappingKey is what a wrapped ring is wrapped under: the provider,
	// its key and, for Vault, the key versions. Once the cell has started
	// it changes only through dataRing.rewrapGeneration, or through a
	// Vault rotation step that adds a key under a newer version of the
	// same transit key: a Secret wrapped under anything else (a GitOps
	// tool that put an old file back, say) is refused with the DataRing
	// condition, and the nodes keep their file.
	// +optional
	WrappingKey string `json:"wrappingKey,omitempty"`
	// Keys are every key the ring has had since the cell recorded it,
	// retired ones kept. A ring the customer's Secret holds later reaches
	// the nodes only as a later state of these: the same key under each
	// id, the current key's id never lower, a retired key never back. A
	// copy from before a rotation has the same fingerprint and fails this.
	// +optional
	Keys []DataRingKey `json:"keys,omitempty"`
	// CurrentKey is the id of the key that seals.
	// +optional
	CurrentKey int64 `json:"currentKey,omitempty"`
	// AcceptedOverride is the aerolvm.io/accept-data-ring value the
	// operator last acted on. A value names one move, from the state the
	// cell was at to the one ring file it let in (its keys and how they
	// are wrapped), so once used it lets nothing else through, left on
	// the cell or put back later.
	// +optional
	AcceptedOverride string `json:"acceptedOverride,omitempty"`
	// Rewrap is the last rewrap dataRing.rewrapGeneration asked for.
	// +optional
	Rewrap *DataRingRewrapStatus `json:"rewrap,omitempty"`
}

// DataRingKey is one key of a data ring: its id, its state, and its check
// value, which names the key and says nothing about it.
type DataRingKey struct {
	ID int64 `json:"id"`
	// State is current, decrypt or retired.
	State string `json:"state"`
	// Check is the key's check value, in hex.
	Check string `json:"check"`
	// Version is the key-store version this key is wrapped under, such as
	// vault:v2; empty for a retired key and for AWS KMS. A Vault rotation
	// step that only adds keys under a newer version of the same transit
	// key goes through on its own; a key recorded here under another
	// version is an older file, and is refused.
	// +optional
	Version string `json:"version,omitempty"`
}

// DataRingRewrapStatus is one rewrap of a remote cell's data ring.
type DataRingRewrapStatus struct {
	// Generation is the dataRing.rewrapGeneration it is for.
	Generation int64 `json:"generation"`
	// Phase is Running (the Job runs), Writing (the new file is checked
	// and being written), Succeeded or Failed.
	Phase string `json:"phase"`
	// Job is the Job's name, in the workers' namespace.
	// +optional
	Job string `json:"job,omitempty"`
	// SourceResourceVersion is wrappedKeySecret's resourceVersion when the
	// Job started: the new file is written only over that version.
	// +optional
	SourceResourceVersion string `json:"sourceResourceVersion,omitempty"`
	// WrappingKey is what the new file is wrapped under.
	// +optional
	WrappingKey string `json:"wrappingKey,omitempty"`
	// Wrapping is a digest of the new file's wrapping, the one a gateway
	// or worker shows on GET /health (data_ring_wrapping) once it has it.
	// +optional
	Wrapping string `json:"wrapping,omitempty"`
	// Message says why a rewrap failed.
	// +optional
	Message string `json:"message,omitempty"`
	// PodsUpdated of PodsTotal gateways and workers run on the new file.
	// +optional
	// +kubebuilder:validation:Minimum=-2147483648
	// +kubebuilder:validation:Maximum=2147483647
	PodsUpdated int32 `json:"podsUpdated,omitempty"`
	// +optional
	// +kubebuilder:validation:Minimum=-2147483648
	// +kubebuilder:validation:Maximum=2147483647
	PodsTotal int32 `json:"podsTotal,omitempty"`
}

// ControlOnlySpec shapes an orchestrator-only cell.
type ControlOnlySpec struct {
	// LinkEndpoints are the addresses, host:port, that remote gateways
	// dial to reach the link Service (a load balancer's name, a
	// port-forward). The servers send them in a remote join's answer.
	// Empty: remote gateways get them from their own orchestrator file.
	// A server reads them only at start, so a change restarts the servers
	// one at a time, the leader last (status.cellLimitsRoll and the
	// CellLimitsInSync condition).
	// +optional
	LinkEndpoints []string `json:"linkEndpoints,omitempty"`
	// LinkService shapes the Service in front of the servers' link
	// listener (port 443). Default LoadBalancer.
	// +optional
	LinkService GatewayServiceSpec `json:"linkService,omitempty"`
	// UpgradeFromMin is spec.version's upgrade_from_min, from its
	// release.json: the oldest release its servers run beside. Set it in
	// the same update as spec.version. An upgrade here moves the servers
	// only and sends it, and the leader refuses one while a node of the
	// data plane runs an older release. Empty, no upgrade starts (fail
	// closed: the leader refuses one without it too), and a Warning event
	// names this field.
	// +kubebuilder:validation:Pattern=`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`
	// +optional
	UpgradeFromMin string `json:"upgradeFromMin,omitempty"`
	// Trial makes this a trial cell: one server (servers.count 1, no
	// servers.logStorage), capped by the limits below. The server gets
	// them as SB_CLUSTER_TRIAL, SB_CLUSTER_MAX_SANDBOXES and
	// SB_CLUSTER_MAX_WORKERS. A server of v0.8.1 or later also reads them
	// from the ConfigMap <name>-cell-limits, so a change to the limits
	// takes effect with no restart. An older server is restarted for it
	// (its pod is made again from its volume), so creates get 503 for a
	// few seconds. To make the cell a paid one, drop trial and set
	// servers.count to 3 in the same update: servers 1 and 2 join, and
	// once both serve, server 0 restarts without the limits. A cell with
	// more than one server cannot become a trial: servers are never
	// removed.
	// +optional
	Trial *TrialSpec `json:"trial,omitempty"`
	// EdgeDomain is the edge domain Aerol gave the data plane this cell
	// serves (an Aerol name). The servers take an edge state report from
	// the data plane's operator only for this domain
	// (SB_CLUSTER_EDGE_DOMAIN). Empty: the cell takes no report.
	// +kubebuilder:validation:MaxLength=253
	// +optional
	EdgeDomain string `json:"edgeDomain,omitempty"`
	// EdgeDeny are the ranges (CIDRs or addresses) and DNS zones that no
	// edge state report may name, such as Aerol's own
	// (SB_CLUSTER_EDGE_DENY). Used only with EdgeDomain.
	// +kubebuilder:validation:MaxItems=64
	// +optional
	EdgeDeny []string `json:"edgeDeny,omitempty"`
	// EdgeHostZones are the DNS zones a host name in an edge state report
	// must be under (SB_CLUSTER_EDGE_HOST_ZONES): load balancer zones,
	// where the cloud runs the DNS. Empty, the default: the servers take
	// IP addresses only. A data plane on AWS needs none: it uses a Network
	// Load Balancer, and its operator reports the NLB's addresses, not its
	// name. A public suffix, a zone over a wildcard rule
	// (elb.amazonaws.com) and a cloud apex (amazonaws.com) are refused. A
	// customer's own zone is taken, with the EdgeHostZoneRisk condition:
	// its owner can point a name somewhere else after the check. A zone a
	// cloud runs for all its customers (elb.us-east-1.amazonaws.com) needs
	// AllowSharedCloudZone. Used only with EdgeDomain.
	// +kubebuilder:validation:MaxItems=64
	// +optional
	EdgeHostZones []string `json:"edgeHostZones,omitempty"`
	// AllowSharedCloudZone lets EdgeHostZones hold a zone a cloud runs for
	// all its customers (SB_CLUSTER_EDGE_ALLOW_SHARED_CLOUD_ZONE). Other
	// tenants' load balancers and Aerol's own are under such a zone, and
	// the deny list is the only guard against them, so EdgeDeny must then
	// name at least one Aerol load balancer under it by its exact host
	// name. The cell shows the EdgeHostZoneRisk condition.
	// +optional
	AllowSharedCloudZone bool `json:"allowSharedCloudZone,omitempty"`
	// Fleet is how Aerol's fleet manager calls the servers: with a fleet
	// ticket, not a standing token. Unset: the servers take no ticket.
	//
	// A server reads the edge settings above and these only when it
	// starts. So when any of them changes, the operator restarts the
	// servers one at a time, the leader last, as it does for a trial's
	// caps (status.cellLimitsRoll and the CellLimitsInSync condition).
	// +optional
	Fleet *FleetTicketSpec `json:"fleet,omitempty"`
	// Join is how the servers' join listener (7003) takes a caller's
	// address from the TLS-passthrough proxies in front of it, Aerol's
	// link routers (microvm #2785). Unset: no PROXY header is read, as
	// before.
	//
	// A server reads it only when it starts, so a change restarts the
	// servers one at a time, the leader last, never during a rollout.
	// CellLimitsInSync and status.joinProxy say when every server runs
	// it. The operator labels the link Service (aerolvm.io/join-proxy-
	// header) once every server takes the header, so the routers send it
	// only then, and says required as soon as the spec asks for it. A
	// server goes to required only once the label has said required for 3
	// minutes (from no header, through optional on its own). To
	// narrow the ranges, required servers go to optional first, the label
	// comes off, and the servers trust fewer ranges 3 minutes later. The
	// step the servers run is status.joinProxyTarget.
	// +optional
	Join *ControlOnlyJoinSpec `json:"join,omitempty"`
	// KeyStore wraps the control ring the servers hold with a key store
	// (wrapped custody, SB_CREDENTIAL_KEY_CUSTODY=wrapped), so the ring is
	// never a plain file on their volumes. The first server's init writes
	// the ring wrapped, and a server join copies the wrapped file. Unset:
	// a plain key file on each server's volume.
	//
	// It is fixed once the cell starts (status.controlRing): the servers
	// would otherwise hold rings of two kinds, or under two keys, partway
	// through a restart. A change after that is refused, with the reason
	// ControlRingChanged, and nothing is restarted. To move a running
	// cell, make a new one. Only ServiceAccountAnnotations may change.
	// A shared operator (a trial cell's) refuses it: it may not make the
	// servers' account. Hand the cell to an operator of its own first.
	// +optional
	KeyStore *ControlRingKeyStore `json:"keyStore,omitempty"`
}

// ControlOnlyJoinSpec is the servers' join listener behind trusted proxies
// (SB_CLUSTER_JOIN_TRUSTED_PROXIES and SB_CLUSTER_JOIN_PROXY_HEADER).
type ControlOnlyJoinSpec struct {
	// TrustedProxies are the proxies' own ranges, CIDRs or single
	// addresses. A connection from them starts with a PROXY protocol v2
	// header, and the join rate limit and audit key on the caller it
	// names; a header from any other peer is refused. Never name pod,
	// node or client ranges: a trusted peer's header is believed entirely.
	// IPv4 wider than /16 and IPv6 wider than /48 are refused, and so is
	// an IPv4-mapped IPv6 range (write it as IPv4). Empty: no header is
	// read.
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MaxLength=43
	// +kubebuilder:validation:items:Pattern=`^(([0-9]{1,3}\.){3}[0-9]{1,3}(/(1[6-9]|2[0-9]|3[0-2]))?|[0-9A-Fa-f:]*:[0-9A-Fa-f:]*(/(4[89]|[5-9][0-9]|1[01][0-9]|12[0-8]))?)$`
	// +kubebuilder:validation:XValidation:rule="self.all(p, !p.matches('(?i)^[0:]*:ffff:'))",message="orchestrator.controlOnly.join.trustedProxies holds an IPv4-mapped range: write it as IPv4"
	// +optional
	TrustedProxies []string `json:"trustedProxies,omitempty"`
	// ProxyHeader is required (the default: a trusted proxy's connection
	// without the header is refused) or optional (it is then its own
	// address), for a rollout with no moment when joins are refused: set
	// the ranges with optional, turn the proxies' header on, then set
	// required. Each step restarts the servers once.
	// +kubebuilder:validation:Enum=required;optional
	// +optional
	ProxyHeader string `json:"proxyHeader,omitempty"`
}

// ControlRingKeyStore is the key store a control-only cell's servers wrap
// their ring with. The operator gives the servers SB_SECRET_PROVIDER, the
// key's settings and SB_CREDENTIAL_KEY_CUSTODY=wrapped, and runs them as
// their own ServiceAccount, <cluster>-server, which nothing else uses: bind
// the key's rights to that account alone (EKS Pod Identity, or IRSA
// through ServiceAccountAnnotations). The account holds no Kubernetes
// rights, and no Kubernetes API token is mounted.
type ControlRingKeyStore struct {
	// Provider is the key store: awskms, the only one for now.
	// +kubebuilder:validation:Enum=awskms
	Provider string `json:"provider"`
	// AWSKMSKeyID is the AWS KMS key that wraps the ring, as its key ARN or
	// alias ARN (SB_SECRET_AWS_KMS_KEY_ID). A plain value, not a Secret: it
	// names the key and grants nothing. The servers call KMS in the ARN's
	// region (AWS_REGION). A bare key id or alias name is refused: it names
	// no region, and EKS Pod Identity gives the servers none.
	// +kubebuilder:validation:MaxLength=2048
	// +kubebuilder:validation:Pattern=`^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:(key|alias)/\S+$`
	AWSKMSKeyID string `json:"awsKMSKeyID"`
	// ServiceAccountAnnotations go on <cluster>-server, such as IRSA's
	// eks.amazonaws.com/role-arn. They may change while the cell runs: a
	// server takes its identity when its pod starts.
	// +optional
	ServiceAccountAnnotations map[string]string `json:"serviceAccountAnnotations,omitempty"`
}

// ControlRingStatus is status.controlRing: the custody of the ring a
// control-only cell's servers hold. Only what the ring depends on: the
// account's annotations are not here, and may change.
type ControlRingStatus struct {
	// Custody is file (a plain key file) or wrapped (by the key store
	// below).
	// +kubebuilder:validation:Enum=file;wrapped
	Custody string `json:"custody"`
	// +optional
	Provider string `json:"provider,omitempty"`
	// +optional
	AWSKMSKeyID string `json:"awsKMSKeyID,omitempty"`
}

// FleetTicketSpec is a control-only cell's fleet ticket settings. The
// operator sets them on the servers as SB_FLEET_CELL_ID,
// SB_FLEET_TICKET_KEY and SB_FLEET_TICKET_KEY_NEXT, after the same checks
// the servers make.
type FleetTicketSpec struct {
	// CellID is the cell's name in the fleet: the cell a ticket must name.
	// a-z, 0-9 and '-', up to 63. Not cells.id, which numbers one
	// customer's cells only.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9-]+$`
	CellID string `json:"cellID"`
	// TicketKey is the AWS region's Ed25519 public key, as AWS KMS
	// GetPublicKey gives it: base64 of the DER. A public key, so a plain
	// value and not a Secret.
	// +kubebuilder:validation:MaxLength=1024
	// +optional
	TicketKey string `json:"ticketKey,omitempty"`
	// TicketKeyNext is the key a KMS rotation moves to. The servers take
	// both while both are set: add it, wait until CellLimitsInSync is
	// True with its observedGeneration equal to metadata.generation
	// (every server restarted with it; right after the edit it can still
	// say True for the old spec), move the fleet manager to it, then make
	// it TicketKey. One of the two keys is needed.
	// +kubebuilder:validation:MaxLength=1024
	// +optional
	TicketKeyNext string `json:"ticketKeyNext,omitempty"`
}

// TrialSpec is a trial cell's limits. Both are required, so a trial is
// never left without a cap.
type TrialSpec struct {
	// MaxSandboxes is the most sandboxes the cell holds, stopped ones
	// included. A create past it gets 429 with the code
	// cell_sandbox_limit.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=2147483647
	MaxSandboxes int32 `json:"maxSandboxes"`
	// MaxWorkers is the most worker nodes the cell admits. A worker that
	// joins past it is refused with the reason worker_limit.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=2147483647
	MaxWorkers int32 `json:"maxWorkers"`
}
