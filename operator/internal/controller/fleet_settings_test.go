package controller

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

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// fleetKey is an Ed25519 public key as AWS KMS GetPublicKey gives it.
func fleetKey(t *testing.T, seed byte) string {
	t.Helper()
	pub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize)).Public()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

// A control-only cell's fleet ticket settings get the checks sandboxd
// makes at start (internal/config fleet_ticket.go), so a bad one is
// refused on the AerolCluster and no server crash-loops.
func TestRefuseFleetSettings(t *testing.T) {
	key, next := fleetKey(t, 1), fleetKey(t, 2)
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, _ := x509.MarshalPKIXPublicKey(p256.Public())
	// The identity point: a key of small order, which would let a
	// signature verify without any private key.
	smallOrder, _ := x509.MarshalPKIXPublicKey(ed25519.PublicKey(append([]byte{1}, make([]byte, 31)...)))
	for _, tc := range []struct {
		name  string
		fleet *v1.FleetTicketSpec
		want  string // "" for taken
	}{
		{name: "none"},
		{name: "a cell and its key", fleet: &v1.FleetTicketSpec{CellID: "use1-acme-7", TicketKey: key}},
		{name: "a rotation: both keys", fleet: &v1.FleetTicketSpec{CellID: "use1-acme-7", TicketKey: key, TicketKeyNext: next}},
		{name: "the next key alone, mid-rotation", fleet: &v1.FleetTicketSpec{CellID: "use1-acme-7", TicketKeyNext: next}},
		{name: "no cell", fleet: &v1.FleetTicketSpec{TicketKey: key}, want: `fleet.cellID must be 1 to 63 of a-z, 0-9 and '-' (the cell's name in the fleet), got ""`},
		{name: "a cell in capitals", fleet: &v1.FleetTicketSpec{CellID: "USE1", TicketKey: key}, want: `fleet.cellID must be`},
		{name: "a cell too long", fleet: &v1.FleetTicketSpec{CellID: strings.Repeat("c", 64), TicketKey: key}, want: `fleet.cellID must be`},
		{name: "no key", fleet: &v1.FleetTicketSpec{CellID: "use1-acme-7"}, want: "fleet needs ticketKey"},
		{name: "a key that is not base64", fleet: &v1.FleetTicketSpec{CellID: "c1", TicketKey: "%%%"}, want: "fleet.ticketKey: not base64"},
		{name: "a next key that is not DER", fleet: &v1.FleetTicketSpec{CellID: "c1", TicketKey: key, TicketKeyNext: base64.StdEncoding.EncodeToString([]byte("raw bytes"))}, want: "fleet.ticketKeyNext: not a public key in DER"},
		{name: "a P-256 key", fleet: &v1.FleetTicketSpec{CellID: "c1", TicketKey: base64.StdEncoding.EncodeToString(ecDER)}, want: "fleet.ticketKey: a *ecdsa.PublicKey key; fleet tickets need an Ed25519 key"},
		{name: "a key of small order", fleet: &v1.FleetTicketSpec{CellID: "c1", TicketKey: base64.StdEncoding.EncodeToString(smallOrder)}, want: "fleet.ticketKey: signing:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := controlOnlyCluster()
			c.Spec.Orchestrator.ControlOnly.Fleet = tc.fleet
			got := refuseSpec(c)
			if tc.want == "" {
				if got != "" {
					t.Fatalf("refused: %s", got)
				}
				return
			}
			if !strings.Contains(got, "orchestrator.controlOnly."+tc.want) {
				t.Fatalf("refuseSpec = %q, want %q", got, tc.want)
			}
		})
	}
}

// The servers get the three settings only when the cell has them, so a
// control-only cell without them renders as before, and only the keys
// given are set.
func TestFleetSettingsReachTheServers(t *testing.T) {
	key, next := fleetKey(t, 1), fleetKey(t, 2)
	tm, err := ParsePodTemplate(templates(t).Data[TemplateServer])
	if err != nil {
		t.Fatal(err)
	}
	srvEnv := func(f *v1.FleetTicketSpec) func(name string) (string, bool) {
		c := controlOnlyCluster()
		c.Spec.Orchestrator.ControlOnly.Fleet = f
		pod, err := Stamp(tm, StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c,
			Node: node("prod-server-1", v1.RoleServer, "", "z-b"), Namespace: testNS, Version: "v0.7.2", PVC: "data-x"})
		if err != nil {
			t.Fatal(err)
		}
		agent := pod.Spec.Containers[containerIndex(pod.Spec.Containers, AgentContainer)]
		return func(name string) (string, bool) {
			v := env(agent, name)
			return v, v != "<unset>"
		}
	}
	none := srvEnv(nil)
	for _, name := range []string{"SB_FLEET_CELL_ID", "SB_FLEET_TICKET_KEY", "SB_FLEET_TICKET_KEY_NEXT"} {
		if v, ok := none(name); ok {
			t.Fatalf("%s = %q with no fleet settings", name, v)
		}
	}
	both := srvEnv(&v1.FleetTicketSpec{CellID: "use1-acme-7", TicketKey: key, TicketKeyNext: next})
	for name, want := range map[string]string{"SB_FLEET_CELL_ID": "use1-acme-7", "SB_FLEET_TICKET_KEY": key, "SB_FLEET_TICKET_KEY_NEXT": next} {
		if v, ok := both(name); !ok || v != want {
			t.Fatalf("%s = %q %v, want %q", name, v, ok, want)
		}
	}
	nextOnly := srvEnv(&v1.FleetTicketSpec{CellID: "use1-acme-7", TicketKeyNext: next})
	if v, ok := nextOnly("SB_FLEET_TICKET_KEY"); ok {
		t.Fatalf("SB_FLEET_TICKET_KEY = %q with only the next key given", v)
	}
	if v, ok := nextOnly("SB_FLEET_TICKET_KEY_NEXT"); !ok || v != next {
		t.Fatalf("SB_FLEET_TICKET_KEY_NEXT = %q %v, want the next key", v, ok)
	}
	keyOnly := srvEnv(&v1.FleetTicketSpec{CellID: "use1-acme-7", TicketKey: key})
	if v, ok := keyOnly("SB_FLEET_TICKET_KEY_NEXT"); ok {
		t.Fatalf("SB_FLEET_TICKET_KEY_NEXT = %q with only the key given", v)
	}
}
