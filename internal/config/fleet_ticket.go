package config

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/aerol-ai/microvm/pkg/fleetticket"
	"github.com/aerol-ai/microvm/pkg/signing"
)

// Fleet tickets (plans/managed-sandbox-plane.md Phase 5 item 6): the
// credential Aerol's fleet manager uses on a BYOC cell instead of a
// standing token (pkg/fleetticket, pkg/api fleet_ticket.go).
//
//	SB_FLEET_CELL_ID           this cell's name in the fleet: the cell a
//	                           ticket must name. a-z, 0-9 and '-', up to 63.
//	SB_FLEET_TICKET_KEY        the region's Ed25519 public key, as AWS KMS
//	                           GetPublicKey gives it: base64 of the DER.
//	SB_FLEET_TICKET_KEY_NEXT   the key a KMS rotation moves to. Both are
//	                           taken while both are set, so a rotation
//	                           needs no outage: add NEXT, move the fleet
//	                           manager to it, then make it the KEY.
//
// They are for the servers of a remote cell: a server with
// SB_CLUSTER_LINK_LISTEN. Set anywhere else, the node refuses to boot,
// because no ticket could ever work there. With no key, tickets are off,
// and a flat cluster or a single node runs as before.
//
// SB_CELL_ID is not the ticket's cell: it numbers one customer's cells
// from 1 to 255, so two customers both have a cell 1, and a ticket for one
// would work on the other.

// loadFleetTicketConfig reads the fleet ticket settings after the link's.
func (cfg *Config) loadFleetTicketConfig() error {
	cfg.FleetCellID = strings.TrimSpace(os.Getenv("SB_FLEET_CELL_ID"))
	cfg.FleetTicketKeys = nil
	for _, env := range []string{"SB_FLEET_TICKET_KEY", "SB_FLEET_TICKET_KEY_NEXT"} {
		raw := strings.TrimSpace(os.Getenv(env))
		if raw == "" {
			continue
		}
		key, err := ParseFleetTicketKey(raw)
		if err != nil {
			return fmt.Errorf("%s: %w", env, err)
		}
		cfg.FleetTicketKeys = append(cfg.FleetTicketKeys, key)
	}
	return cfg.validateFleetTicketConfig()
}

func (cfg *Config) validateFleetTicketConfig() error {
	if cfg.FleetCellID == "" && len(cfg.FleetTicketKeys) == 0 {
		return nil
	}
	if cfg.ClusterLinkListenAddr == "" || !cfg.EnableCluster || !cfg.IsServer() {
		return errors.New("SB_FLEET_CELL_ID and SB_FLEET_TICKET_KEY are for the servers of a remote cell: they need SB_CLUSTER_LINK_LISTEN")
	}
	if !fleetticket.ValidCell(cfg.FleetCellID) {
		return fmt.Errorf("SB_FLEET_CELL_ID must be 1 to %d of a-z, 0-9 and '-' (the cell's name in the fleet), got %q", fleetticket.MaxCellLen, cfg.FleetCellID)
	}
	if len(cfg.FleetTicketKeys) == 0 {
		return errors.New("SB_FLEET_CELL_ID needs SB_FLEET_TICKET_KEY: with no key, no ticket can be checked")
	}
	return nil
}

// ParseFleetTicketKey reads a region key: base64 of a PKIX DER Ed25519
// public key, which is what AWS KMS GetPublicKey returns for an
// ECC_NIST_EDWARDS25519 key. Any other key type is refused: the plan's
// tickets are Ed25519 (ER9).
func ParseFleetTicketKey(raw string) (ed25519.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil, errors.New("not base64 (give the key as AWS KMS GetPublicKey returns it: base64 of the DER)")
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, errors.New("not a public key in DER (give the key as AWS KMS GetPublicKey returns it)")
	}
	key, ok := pub.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("a %T key; fleet tickets need an Ed25519 key (KMS key spec ECC_NIST_EDWARDS25519)", pub)
	}
	// The checker's own key check: a point of small order would let a
	// signature verify without the private key.
	if _, err := signing.NewKeySet(key); err != nil {
		return nil, err
	}
	return key, nil
}

// FleetTicketsOn reports whether this node takes fleet tickets: a server
// of a remote cell with a region key.
func (c Config) FleetTicketsOn() bool { return c.RemoteCell() && len(c.FleetTicketKeys) > 0 }

// RemoteCell reports whether this node is a server of a remote cell: one
// that serves remote gateways over the link (SB_CLUSTER_LINK_LISTEN).
// Aerol runs these servers, so some admin routes there are Aerol's
// (internal/routetable AerolOnRemoteCell).
func (c Config) RemoteCell() bool {
	return c.EnableCluster && c.IsServer() && c.ClusterLinkListenAddr != ""
}
