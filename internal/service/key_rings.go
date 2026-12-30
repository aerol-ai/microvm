package service

import (
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// Two key rings (plans/managed-sandbox-plane.md Phase 4a, D6).
//
// A node holds one key ring, s.cipher (config.KeyRing says which). On a
// single node and in a flat cluster it does every job. In a split cell the
// orchestrator's servers hold Aerol's control ring and the customer's
// gateways and workers hold the data ring, and the two never meet: no join
// answer carries a ring to a remote node (internal/cluster remoteJoinAnswer).
//
// So each user of s.cipher asks for it by what it seals, and gets nil on a
// node whose ring is not for that job. nil is the "no key configured" path
// every caller already has, so a wrong-side use fails closed instead of
// sealing the customer's data under Aerol's ring (or the reverse):
//
//	dataRing     the customer's data: env, registry and mount
//	             credentials, cluster_secrets (the local provider), the
//	             egress CA key, move bundles and the moved-in record,
//	             ring-derived sandbox-token keys, keyed request digests
//	             (create idempotency, the audit exec digest), and the
//	             store's toolbox tokens. nil on a control node.
//	controlRing  what only orchestrator servers open: the server signing
//	             seed, and the key an enrollment credential's successor is
//	             made with (api_token_renewal.go). nil on a data node.
//	sharedRing   values both sides must open: cloud-identity signing keys
//	             sealed with the ring, which any node made and opened
//	             before servers signed. nil on both sides of a split cell,
//	             whose identity keys are sealed for servers only.
//
// Ring upkeep (key_rotation.go, key_custody.go) acts on s.cipher itself:
// rotating, restoring and revoking are about whichever ring this node holds,
// and each node reseals only the rows its own ring sealed.
// TestKeyRingCallSites fails on any other use of s.cipher.

// KeyRingInsecureShared is /health's key_ring on a lab's orchestrator
// node that keeps one shared ring (config.SharedRingLab).
const KeyRingInsecureShared = "insecure-shared"

// RolePinsInsecureNone is /health's role_pins on a remote gateway or
// worker with no role pins, on the lab switch (config.NoRolePinsLab).
const RolePinsInsecureNone = "insecure-none"

// keyRing is the ring this node holds. A zero Service is a single node.
func (s *Service) keyRing() config.KeyRing {
	if s == nil {
		return config.KeyRingShared
	}
	return s.cfg.KeyRing()
}

// DataRingFor is the ring that seals the customer's data on a node with
// cfg: the node's own ring, or nil on a control node. pkg/daemon opens the
// store with it, so the store's one-time sealing of an old release's
// plaintext rows follows the same rule as New.
func DataRingFor(cfg config.Config, c *secrets.Cipher) *secrets.Cipher {
	if cfg.KeyRing() == config.KeyRingControl {
		return nil
	}
	return c
}

func (s *Service) dataRing() *secrets.Cipher {
	if s == nil {
		return nil
	}
	return DataRingFor(s.cfg, s.cipher)
}

func (s *Service) controlRing() *secrets.Cipher {
	if s == nil || s.keyRing() == config.KeyRingData {
		return nil
	}
	return s.cipher
}

func (s *Service) sharedRing() *secrets.Cipher {
	if s == nil || s.keyRing() != config.KeyRingShared {
		return nil
	}
	return s.cipher
}
