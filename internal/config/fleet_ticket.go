package config

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/aerol-ai/microvm/pkg/fleetticket"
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
		key, err := fleetticket.ParseKey(raw)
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
