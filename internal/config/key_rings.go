package config

import (
	"errors"
	"fmt"
	"os"
)

// Two key rings (plans/managed-sandbox-plane.md Phase 4a, D6).
//
// The server key ring (SB_CREDENTIAL_ENCRYPTION_KEY, its ring file, or the
// wrapped file) seals what a node keeps secret. On a single node and in a
// flat cluster one ring does every job. A BYOC cell splits it in two:
//
//	data ring     the customer's: env, registry and mount credentials,
//	              toolbox tokens, the egress CA key, move bundles,
//	              cluster_secrets, sandbox-token keys, keyed digests.
//	              Held by gateways and workers (SB_CLUSTER_ORCHESTRATOR=
//	              remote), wrapped by a key store the customer holds, and
//	              never sent over the link: a remote join's answer carries
//	              no key ring (internal/cluster remoteJoinAnswer).
//	control ring  Aerol's: what only the orchestrator opens (the server
//	              signing seed, until Phase 4b moves it). Held by
//	              orchestrator nodes that listen for links and serve no
//	              sandbox route.
//
// A node still holds one ring. The two never meet because the data ring is
// made on the customer's side and nothing carries it across; which users
// may use the ring on which node is internal/service's key_rings.go.

// KeyRing is the ring a node holds.
type KeyRing int

const (
	// KeyRingShared is one ring for both jobs: a single node, a flat
	// cluster, and anything not split. The default.
	KeyRingShared KeyRing = iota
	// KeyRingControl is an orchestrator node of a split cell: it listens
	// for links (SB_CLUSTER_LINK_LISTEN) and serves no sandbox route
	// (SB_CLUSTER_SERVE_SANDBOX_ROUTES=false, which only a server-only node
	// may set). It never holds the customer's data ring.
	KeyRingControl
	// KeyRingData is a gateway or worker of a split cell
	// (SB_CLUSTER_ORCHESTRATOR=remote). It holds the data ring.
	KeyRingData
)

func (k KeyRing) String() string {
	switch k {
	case KeyRingControl:
		return "control"
	case KeyRingData:
		return "data"
	}
	return "shared"
}

// KeyRing reports which ring this node holds. A link listener on a node
// that still serves sandbox routes (a lab shape) keeps one shared ring: it
// seals its own sandboxes' data, so it needs the ring for both jobs.
func (c Config) KeyRing() KeyRing {
	switch {
	case !c.EnableCluster:
		return KeyRingShared
	case c.ClusterOrchestratorRemote:
		return KeyRingData
	case c.ClusterLinkListenAddr != "" && c.ClusterNoSandboxRoutes:
		return KeyRingControl
	}
	return KeyRingShared
}

// errDataRingNotWrapped is a remote node whose data ring is not wrapped.
var errDataRingNotWrapped = errors.New("SB_CLUSTER_ORCHESTRATOR=remote needs SB_CREDENTIAL_KEY_CUSTODY=wrapped: a gateway's or worker's data ring is wrapped by a key store the customer holds (SB_SECRET_PROVIDER awskms, vault or pkcs11), and the orchestrator never sends one; make it once with `sandboxd key wrap --generate --seed` and give the wrapped file to every gateway and worker (set SB_CLUSTER_INSECURE_CREDENTIALS=true to opt out, for a lab only)")

// checkDataRing is checkClusterCredentialKey on a gateway or worker of a
// split cell: only the data ring counts, and only wrapped. A plaintext key
// or ring file is refused even next to a wrapped file: the custody rule
// itself (secrets.DecideCustody) would stop the boot over it anyway, and
// saying so here names the setting to change.
func checkDataRing(cfg Config) error {
	if cfg.CredentialKeyCustody != "wrapped" {
		return errDataRingNotWrapped
	}
	if _, err := os.Stat(cfg.CredentialKeyWrappedPath); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("SB_CLUSTER_ORCHESTRATOR=remote needs this data plane's wrapped data ring at %s (SB_CREDENTIAL_ENCRYPTION_KEY_WRAPPED_PATH): the orchestrator never sends a key ring, so every gateway and worker gets the same wrapped file from the customer's side (set SB_CLUSTER_INSECURE_CREDENTIALS=true to opt out, for a lab only)", cfg.CredentialKeyWrappedPath)
		}
		return fmt.Errorf("stat %s: %w", cfg.CredentialKeyWrappedPath, err)
	}
	return nil
}
