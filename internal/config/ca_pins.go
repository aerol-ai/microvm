package config

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// Customer-owned data-plane identity (plans/managed-sandbox-plane.md
// Phase 4h, CEO-D8). In BYOC the customer's root CA issues two sub-CAs:
// one for its gateways and workers, kept on its side, and one for Aerol's
// orchestrator nodes. Every node trusts the root (ca.crt), so the cluster
// id never changes; the pins file says which sub-CA may sign which role:
//
//	{"orchestrator": ["sha256:<hex>"], "data_plane": ["sha256:<hex>"]}
//
//	orchestrator  the CAs that may sign the server role
//	data_plane    the CAs that may sign the worker and ingress (gateway) roles
//
// Each entry is a CA's SubjectPublicKeyInfo hash, the same form as the
// cluster id (internal/cluster CACertHash). Every node re-reads the file
// when it changes (internal/cluster ca_pins.go), so the take-home swap of
// the orchestrator pin (Phase 7 item 6) reaches running nodes with no
// restart. Off unless SB_CLUSTER_CA_PINS_FILE is set: a cluster without it
// trusts its CA for every role, as before.

// caPinPrefix starts every pin, as it starts a cluster id.
const caPinPrefix = "sha256:"

// CAPinsFile is SB_CLUSTER_CA_PINS_FILE: which CA may sign which role.
type CAPinsFile struct {
	// Orchestrator lists the CAs that may sign the server role.
	Orchestrator []string `json:"orchestrator"`
	// DataPlane lists the CAs that may sign the worker and ingress roles.
	DataPlane []string `json:"data_plane"`
}

// ParseCAPinsFile reads and checks a pins file. Pins are lower-cased. A
// file is refused when a list is empty, an entry is not sha256:<64 hex>,
// an entry is listed twice, one CA is in both lists, or the file has a
// field this build does not know.
//
// Unlike the orchestrator file, an unknown field is refused, not skipped:
// this file says who is trusted, and a field a newer operator added could
// narrow that trust. Skipping it would trust more than the file says. A
// node keeps its last good pins instead (and refuses to start with none).
// An empty list is refused too, so a file can never turn pinning off.
func ParseCAPinsFile(data []byte) (CAPinsFile, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f CAPinsFile
	if err := dec.Decode(&f); err != nil {
		return CAPinsFile{}, fmt.Errorf("ca pins file: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return CAPinsFile{}, errors.New("ca pins file: more than one JSON value")
	}
	orch, err := checkCAPins("orchestrator", f.Orchestrator)
	if err != nil {
		return CAPinsFile{}, err
	}
	dp, err := checkCAPins("data_plane", f.DataPlane)
	if err != nil {
		return CAPinsFile{}, err
	}
	for _, p := range orch {
		for _, q := range dp {
			if p == q {
				return CAPinsFile{}, fmt.Errorf("ca pins file: %s is in both orchestrator and data_plane: one CA may not sign both the orchestrator and the data plane", p)
			}
		}
	}
	return CAPinsFile{Orchestrator: orch, DataPlane: dp}, nil
}

// checkCAPins checks and lower-cases one list.
func checkCAPins(name string, pins []string) ([]string, error) {
	if len(pins) == 0 {
		return nil, fmt.Errorf("ca pins file: %s is empty: name at least one CA", name)
	}
	out := make([]string, 0, len(pins))
	seen := map[string]bool{}
	for _, raw := range pins {
		p := strings.ToLower(strings.TrimSpace(raw))
		sum, ok := strings.CutPrefix(p, caPinPrefix)
		if b, err := hex.DecodeString(sum); !ok || err != nil || len(b) != 32 {
			return nil, fmt.Errorf("ca pins file: %s entry %q is not sha256:<64 hex digits>", name, raw)
		}
		if seen[p] {
			return nil, fmt.Errorf("ca pins file: %s lists %s twice", name, p)
		}
		seen[p] = true
		out = append(out, p)
	}
	return out, nil
}

// ReadCAPinsFile reads and checks the pins file at path.
func ReadCAPinsFile(path string) (CAPinsFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return CAPinsFile{}, fmt.Errorf("ca pins file: %w", err)
	}
	return ParseCAPinsFile(data)
}

// loadCAPinsConfig reads SB_CLUSTER_CA_PINS_FILE. Pins bind roles to the
// sub-CAs of an external CA, so they need external-CA mode: a cluster that
// signs its own certificates has one CA, which signs every role. The file
// is read here so a bad one stops the start with its reason; the cluster
// package reads it again with the TLS material, to check it against the
// trust anchor and this node's own certificate.
func (cfg *Config) loadCAPinsConfig() error {
	cfg.ClusterCAPinsFile = strings.TrimSpace(os.Getenv("SB_CLUSTER_CA_PINS_FILE"))
	if cfg.ClusterCAPinsFile == "" {
		return nil
	}
	switch {
	case !cfg.EnableCluster:
		return errors.New("SB_CLUSTER_CA_PINS_FILE needs SB_ENABLE_CLUSTER=true")
	case !cfg.ClusterExternalCA:
		return errors.New("SB_CLUSTER_CA_PINS_FILE needs SB_CLUSTER_EXTERNAL_CA=true: pins say which sub-CA of an external CA may sign which role, and a cluster that signs its own certificates has one CA")
	case cfg.ClusterTLSDir == "":
		return errors.New("SB_CLUSTER_CA_PINS_FILE needs SB_CLUSTER_TLS_DIR")
	}
	if _, err := ReadCAPinsFile(cfg.ClusterCAPinsFile); err != nil {
		return fmt.Errorf("SB_CLUSTER_CA_PINS_FILE: %w", err)
	}
	return nil
}
