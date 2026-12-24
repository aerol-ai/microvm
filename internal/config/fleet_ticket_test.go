package config

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"
)

// kmsKey is an Ed25519 public key as AWS KMS GetPublicKey gives it.
func kmsKey(t *testing.T, seed byte) (string, ed25519.PublicKey) {
	t.Helper()
	pub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der), pub
}

// remoteCell is a server of a remote cell.
func remoteCell() Config {
	return Config{EnableCluster: true, NodeRole: NodeRoleServer, ClusterLinkListenAddr: "0.0.0.0:7443", ClusterNoSandboxRoutes: true}
}

// Off by default: a single node, a flat cluster and a remote cell with no
// key take no ticket, and Load leaves both settings empty.
func TestFleetTicketDefaults(t *testing.T) {
	t.Setenv("SB_ENTERPRISE_MODE", "false")
	t.Setenv("SB_PAT_TOKEN", "pat-token")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.FleetCellID != "" || cfg.FleetTicketKeys != nil || cfg.FleetTicketsOn() || cfg.RemoteCell() {
		t.Fatalf("fleet tickets on by default: cell %q, %d keys, on %v, remote cell %v",
			cfg.FleetCellID, len(cfg.FleetTicketKeys), cfg.FleetTicketsOn(), cfg.RemoteCell())
	}
	for name, c := range map[string]Config{
		"single node":                 {},
		"flat server":                 {EnableCluster: true, NodeRole: NodeRoleServer},
		"remote-mode worker":          {EnableCluster: true, NodeRole: NodeRoleWorker, ClusterOrchestratorRemote: true},
		"remote cell with no key":     remoteCell(),
		"a link listener, no cluster": {NodeRole: NodeRoleServer, ClusterLinkListenAddr: "0.0.0.0:7443"},
	} {
		if c.FleetTicketsOn() {
			t.Errorf("%s: takes tickets", name)
		}
		if c.RemoteCell() != (name == "remote cell with no key") {
			t.Errorf("%s: RemoteCell = %v", name, c.RemoteCell())
		}
	}

	// Set on a single node, the node refuses to boot, naming the setting.
	key, _ := kmsKey(t, 1)
	t.Setenv("SB_FLEET_TICKET_KEY", key)
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "need SB_CLUSTER_LINK_LISTEN") {
		t.Fatalf("a key on a single node = %v", err)
	}
	t.Setenv("SB_FLEET_TICKET_KEY", "not base64!")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_FLEET_TICKET_KEY: not base64") {
		t.Fatalf("a bad key = %v", err)
	}
}

func TestLoadFleetTicketConfig(t *testing.T) {
	current, currentPub := kmsKey(t, 1)
	next, nextPub := kmsKey(t, 2)
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, _ := x509.MarshalPKIXPublicKey(p256.Public())
	// The identity point: a key of small order, which would let a
	// signature verify without any private key.
	smallOrder, _ := x509.MarshalPKIXPublicKey(ed25519.PublicKey(append([]byte{1}, make([]byte, 31)...)))
	for _, tc := range []struct {
		name               string
		cfg                Config
		cell, key, keyNext string
		wantErr            string
		wantKeys           []ed25519.PublicKey
	}{
		{name: "nothing set", cfg: remoteCell()},
		{name: "a cell and its key", cfg: remoteCell(), cell: "use1-acme-7", key: current, wantKeys: []ed25519.PublicKey{currentPub}},
		{name: "a rotation: the key and the next", cfg: remoteCell(), cell: "use1-acme-7", key: current, keyNext: next, wantKeys: []ed25519.PublicKey{currentPub, nextPub}},
		{name: "the next key alone, mid-rotation", cfg: remoteCell(), cell: "use1-acme-7", keyNext: next, wantKeys: []ed25519.PublicKey{nextPub}},
		{name: "spaces around the values", cfg: remoteCell(), cell: " use1-acme-7 ", key: " " + current + " ", wantKeys: []ed25519.PublicKey{currentPub}},
		{name: "a key with no cell", cfg: remoteCell(), key: current, wantErr: "SB_FLEET_CELL_ID must be"},
		{name: "a cell with no key", cfg: remoteCell(), cell: "use1-acme-7", wantErr: "needs SB_FLEET_TICKET_KEY"},
		{name: "a cell name in capitals", cfg: remoteCell(), cell: "USE1", key: current, wantErr: "SB_FLEET_CELL_ID must be"},
		{name: "a cell name too long", cfg: remoteCell(), cell: strings.Repeat("c", 64), key: current, wantErr: "SB_FLEET_CELL_ID must be"},
		{name: "on a flat server", cfg: Config{EnableCluster: true, NodeRole: NodeRoleServer}, cell: "c1", key: current, wantErr: "need SB_CLUSTER_LINK_LISTEN"},
		{name: "a cell id alone on a flat server", cfg: Config{EnableCluster: true, NodeRole: NodeRoleServer}, cell: "c1", wantErr: "need SB_CLUSTER_LINK_LISTEN"},
		{name: "on a remote-mode gateway", cfg: Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterOrchestratorRemote: true}, cell: "c1", key: current, wantErr: "need SB_CLUSTER_LINK_LISTEN"},
		{name: "a key that is not base64", cfg: remoteCell(), cell: "c1", key: "%%%", wantErr: "SB_FLEET_TICKET_KEY: not base64"},
		{name: "a next key that is not DER", cfg: remoteCell(), cell: "c1", key: current, keyNext: base64.StdEncoding.EncodeToString([]byte("raw bytes")), wantErr: "SB_FLEET_TICKET_KEY_NEXT: not a public key in DER"},
		{name: "a P-256 key", cfg: remoteCell(), cell: "c1", key: base64.StdEncoding.EncodeToString(ecDER), wantErr: "need an Ed25519 key"},
		{name: "a key of small order", cfg: remoteCell(), cell: "c1", key: base64.StdEncoding.EncodeToString(smallOrder), wantErr: "SB_FLEET_TICKET_KEY: signing:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SB_FLEET_CELL_ID", tc.cell)
			t.Setenv("SB_FLEET_TICKET_KEY", tc.key)
			t.Setenv("SB_FLEET_TICKET_KEY_NEXT", tc.keyNext)
			cfg := tc.cfg
			err := cfg.loadFleetTicketConfig()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(cfg.FleetTicketKeys) != len(tc.wantKeys) {
				t.Fatalf("keys = %d, want %d", len(cfg.FleetTicketKeys), len(tc.wantKeys))
			}
			for i, k := range tc.wantKeys {
				if !k.Equal(cfg.FleetTicketKeys[i]) {
					t.Fatalf("key %d differs", i)
				}
			}
			if cfg.FleetCellID != strings.TrimSpace(tc.cell) || cfg.FleetTicketsOn() != (len(tc.wantKeys) > 0) {
				t.Fatalf("cell %q, on %v", cfg.FleetCellID, cfg.FleetTicketsOn())
			}
		})
	}
}
