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
	// is the operator's credential on the remote cell.
	EnrollmentSecret corev1.LocalObjectReference `json:"enrollmentSecret"`
}

// ControlOnlySpec shapes an orchestrator-only cell.
type ControlOnlySpec struct {
	// LinkEndpoints are the addresses, host:port, that remote gateways
	// dial to reach the link Service (a load balancer's name, a
	// port-forward). The servers send them in a remote join's answer.
	// Empty: remote gateways get them from their own orchestrator file.
	// +optional
	LinkEndpoints []string `json:"linkEndpoints,omitempty"`
	// LinkService shapes the Service in front of the servers' link
	// listener (port 443). Default LoadBalancer.
	// +optional
	LinkService GatewayServiceSpec `json:"linkService,omitempty"`
}
