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
//	                        under, comma separated. Empty, the cell takes
//	                        IP addresses only: the default. A data plane on
//	                        AWS needs no zone: it uses a Network Load
//	                        Balancer, and its operator reports the NLB's
//	                        addresses, not its name. No zone may hold
//	                        unrelated owners' names at once: a public
//	                        suffix, a wildcard rule's parent and a cloud
//	                        apex are refused (edgedns.HostZoneKind). A
//	                        customer's own zone is taken, with a warning
//	                        at start: its owner can point a name elsewhere
//	                        after the check.
//	SB_CLUSTER_EDGE_ALLOW_SHARED_CLOUD_ZONE
//	                        true takes a zone a cloud runs for all its
//	                        customers (elb.us-east-1.amazonaws.com), with
//	                        a warning at start. Other tenants' load
//	                        balancers and Aerol's own are under it, so
//	                        SB_CLUSTER_EDGE_DENY must name at least one
//	                        Aerol load balancer under it by its exact host
//	                        name (#2207).
//
// They are for the servers of a remote cell (RemoteCell): only there does
// a customer's operator report. Set anywhere else, the node refuses to
// boot, as the fleet ticket settings do.

// loadEdgeStateConfig reads the edge state settings after the link's.
func (cfg *Config) loadEdgeStateConfig() error {
	domain := strings.TrimSpace(os.Getenv("SB_CLUSTER_EDGE_DOMAIN"))
	deny := strings.TrimSpace(os.Getenv("SB_CLUSTER_EDGE_DENY"))
	hostZones := strings.TrimSpace(os.Getenv("SB_CLUSTER_EDGE_HOST_ZONES"))
	allowShared, allowSet, err := envBoolStrict("SB_CLUSTER_EDGE_ALLOW_SHARED_CLOUD_ZONE")
	if err != nil {
		return err
	}
	cfg.ClusterEdgeDomain, cfg.ClusterEdgeDenied, cfg.ClusterEdgeHostZones = "", edgedns.Denied{}, nil
	cfg.ClusterEdgeAllowSharedCloudZone = false
	if domain == "" && deny == "" && hostZones == "" && !allowSet {
		return nil
	}
	if !cfg.RemoteCell() {
		return errors.New("SB_CLUSTER_EDGE_DOMAIN, SB_CLUSTER_EDGE_DENY, SB_CLUSTER_EDGE_HOST_ZONES and SB_CLUSTER_EDGE_ALLOW_SHARED_CLOUD_ZONE are for the servers of a remote cell: they need SB_CLUSTER_LINK_LISTEN")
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
	if err := edgedns.CheckHostZones(edgedns.HostZoneSettings{Zones: "SB_CLUSTER_EDGE_HOST_ZONES", Deny: "SB_CLUSTER_EDGE_DENY",
		AllowShared: "SB_CLUSTER_EDGE_ALLOW_SHARED_CLOUD_ZONE=true"}, zones, denied, allowShared); err != nil {
		return err
	}
	cfg.ClusterEdgeHostZones, cfg.ClusterEdgeAllowSharedCloudZone = zones, allowShared
	return nil
}
