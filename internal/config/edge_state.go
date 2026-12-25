package config

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/aerol-ai/microvm/pkg/edgedns"
)

// The edge state report's cell settings (plans/managed-sandbox-plane.md
// Phase 6 item 2, errata E-3; pkg/edgedns report.go). The fleet manager
// sets both when it makes the cell.
//
//	SB_CLUSTER_EDGE_DOMAIN  D, the data plane's edge domain: the one
//	                        domain this cell takes a report for. Unset,
//	                        the cell refuses every report (409
//	                        no_recorded_domain), so a cell made without
//	                        it can never be told a domain.
//	SB_CLUSTER_EDGE_DENY    Aerol's own address ranges and DNS zones,
//	                        comma separated (CIDRs, addresses, zones): no
//	                        report may name one, so a customer cannot have
//	                        Aerol point a public name at Aerol's machines.
//	SB_CLUSTER_EDGE_HOST_ZONES
//	                        the DNS zones a report's host name must be
//	                        under, comma separated: load balancer zones
//	                        where the cloud answers the DNS, not the
//	                        customer, so the name cannot move to Aerol's
//	                        machines after the check. Empty, the cell
//	                        takes IP addresses only. There is no built-in
//	                        list. An AWS load balancer has a host name and
//	                        no fixed address, so a cell serving AWS lists
//	                        each region's zone: a network load balancer is
//	                        <name>.elb.<region>.amazonaws.com, so
//	                        elb.us-east-1.amazonaws.com; an application or
//	                        classic one is under elb.amazonaws.com.
//
// They are for the servers of a remote cell (RemoteCell): only there does
// a customer's operator report. Set anywhere else, the node refuses to
// boot, as the fleet ticket settings do.

// loadEdgeStateConfig reads the edge state settings after the link's.
func (cfg *Config) loadEdgeStateConfig() error {
	domain := strings.TrimSpace(os.Getenv("SB_CLUSTER_EDGE_DOMAIN"))
	deny := strings.TrimSpace(os.Getenv("SB_CLUSTER_EDGE_DENY"))
	hostZones := strings.TrimSpace(os.Getenv("SB_CLUSTER_EDGE_HOST_ZONES"))
	cfg.ClusterEdgeDomain, cfg.ClusterEdgeDenied, cfg.ClusterEdgeHostZones = "", edgedns.Denied{}, nil
	if domain == "" && deny == "" && hostZones == "" {
		return nil
	}
	if !cfg.RemoteCell() {
		return errors.New("SB_CLUSTER_EDGE_DOMAIN, SB_CLUSTER_EDGE_DENY and SB_CLUSTER_EDGE_HOST_ZONES are for the servers of a remote cell: they need SB_CLUSTER_LINK_LISTEN")
	}
	if domain != "" {
		if err := edgedns.ValidDomain(domain); err != nil {
			return fmt.Errorf("SB_CLUSTER_EDGE_DOMAIN: %w", err)
		}
		cfg.ClusterEdgeDomain = strings.TrimSuffix(strings.ToLower(domain), ".")
	}
	denied, err := edgedns.ParseDenied("SB_CLUSTER_EDGE_DENY", deny)
	if err != nil {
		return err
	}
	cfg.ClusterEdgeDenied = denied
	zones, err := edgedns.ParseHostZones("SB_CLUSTER_EDGE_HOST_ZONES", hostZones)
	if err != nil {
		return err
	}
	cfg.ClusterEdgeHostZones = zones
	return nil
}
