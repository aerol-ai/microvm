package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/aerol-ai/microvm/pkg/secrets"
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
//	              signing seed, until Phase 4b moves it). Held by every
//	              orchestrator node that listens for links
//	              (SB_CLUSTER_LINK_LISTEN), whatever else it sets.
//
// A node still holds one ring. The two never meet because the data ring is
// made on the customer's side and nothing carries it across; which users
// may use the ring on which node is internal/service's key_rings.go.
//
// A control node never infers it may hold more: the link listener alone
// makes it one, and it refuses to start with anything that would make it
// a holder of the data plane's data (checkControlRing). The one way out is
// SB_CLUSTER_INSECURE_SHARED_RING=true, for a lab, which keeps one shared
// ring, logs a warning at start and shows on /health.

// KeyRing is the ring a node holds.
type KeyRing int

const (
	// KeyRingShared is one ring for both jobs: a single node, a flat
	// cluster, and anything not split. The default.
	KeyRingShared KeyRing = iota
	// KeyRingControl is an orchestrator node of a split cell: any node
	// that listens for links (SB_CLUSTER_LINK_LISTEN). It never holds the
	// customer's data ring.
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

// KeyRing reports which ring this node holds. The link listener alone
// decides it for an orchestrator node: nothing else it sets (its routes,
// its roles) is read as leave to hold more. Only the lab opt-out keeps a
// shared ring there.
func (c Config) KeyRing() KeyRing {
	switch {
	case !c.EnableCluster:
		return KeyRingShared
	case c.ClusterOrchestratorRemote:
		return KeyRingData
	case c.ClusterLinkListenAddr != "" && !c.ClusterInsecureSharedRing:
		return KeyRingControl
	}
	return KeyRingShared
}

// SharedRingLab reports a link-listener node on the lab opt-out: it holds
// one ring for both jobs, so it could open the data plane's sealed data.
// sandboxd warns at start and /health shows it.
func (c Config) SharedRingLab() bool {
	return c.EnableCluster && c.ClusterLinkListenAddr != "" && c.ClusterInsecureSharedRing
}

// checkControlRing refuses a control node anything that would make it hold
// the data plane's data:
//
//   - Sandbox routes. It holds no data ring, so it can seal no sandbox's
//     data (its roles follow: SB_CLUSTER_SERVE_SANDBOX_ROUTES=false is for
//     server-only nodes).
//   - SB_CLUSTER_INSECURE_CREDENTIALS. That switch skips the cluster's
//     key checks so a node runs on a plain key handed in from outside its
//     cell, which is how a lab gives nodes a plain data ring. A control
//     node's ring comes only from its own cell: init on the first server
//     writes it, a server join copies it. That plain key in sandboxd.env
//     is the control ring itself, so it is not refused.
//
// A data ring by its other name, SB_CLUSTER_ORCHESTRATOR=remote, is
// already refused with a link listener: the listener needs the server role
// and remote mode refuses it (validateLinkConfig). A wrapped file
// cannot be told apart from a data ring by its bytes; the guard there is
// that nothing sends the data ring to this side (no join answer carries
// it, and the operator gives one only to a remote cell's nodes).
func checkControlRing(cfg Config) error {
	if cfg.KeyRing() != KeyRingControl {
		return nil
	}
	const optOut = " (SB_CLUSTER_INSECURE_SHARED_RING=true keeps one shared ring, for a lab only)"
	if !cfg.ClusterNoSandboxRoutes {
		return errors.New("SB_CLUSTER_LINK_LISTEN makes this node an orchestrator node that holds only the control ring, so it can seal no sandbox's data: set SB_CLUSTER_SERVE_SANDBOX_ROUTES=false and give it only the server role" + optOut)
	}
	if cfg.ClusterInsecureCredentials {
		return errors.New("SB_CLUSTER_LINK_LISTEN refuses SB_CLUSTER_INSECURE_CREDENTIALS=true: an orchestrator node's ring comes only from its own cell (init on the first server, a server join after), never from a plain key handed in past the key checks, which could be the data plane's" + optOut)
	}
	return nil
}

// checkManagedRing: the operator's copy of the ring
// (SB_CREDENTIAL_KEY_WRAPPED_SOURCE) is a wrapped ring, so it means
// something only with wrapped custody; and it must not be the key file
// itself, which sandboxd writes and the Secret's mount never allows.
func checkManagedRing(cfg Config) error {
	src := cfg.CredentialKeyWrappedSource
	switch {
	case src == "":
		return nil
	case cfg.CredentialKeyCustody != "wrapped":
		return errors.New("SB_CREDENTIAL_KEY_WRAPPED_SOURCE needs SB_CREDENTIAL_KEY_CUSTODY=wrapped: it is the operator's copy of a wrapped data ring")
	case filepath.Clean(src) == filepath.Clean(cfg.CredentialKeyWrappedPath):
		return fmt.Errorf("SB_CREDENTIAL_KEY_WRAPPED_SOURCE is the key file itself (%s): it must be the operator's read-only copy, apart from the file sandboxd writes", src)
	}
	return nil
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
	// The whole file check, not a stat: a directory, a file others can
	// read or one that is not a ring would pass a stat here and stop the
	// boot later in openServerKey (Phase 4a review P3-1).
	if _, err := secrets.CheckWrappedKeyFile(cfg.CredentialKeyWrappedPath); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("SB_CLUSTER_ORCHESTRATOR=remote needs this data plane's wrapped data ring at %s (SB_CREDENTIAL_ENCRYPTION_KEY_WRAPPED_PATH): the orchestrator never sends a key ring, so every gateway and worker gets the same wrapped file from the customer's side (set SB_CLUSTER_INSECURE_CREDENTIALS=true to opt out, for a lab only)", cfg.CredentialKeyWrappedPath)
		}
		return fmt.Errorf("SB_CLUSTER_ORCHESTRATOR=remote: the wrapped data ring at %s cannot be used: %w", cfg.CredentialKeyWrappedPath, err)
	}
	return nil
}
