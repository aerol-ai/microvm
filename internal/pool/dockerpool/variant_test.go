package dockerpool

import (
	"context"
	"testing"

	"github.com/aerol-ai/microvm/pkg/models"
)

// A key with no variant keeps the exact key string it had before Variant
// existed: the Docker and containerd pools, their pins and their API
// entries, must not move to new keys.
func TestKeyStringWithoutVariantIsUnchanged(t *testing.T) {
	k := Key{Image: "alpine:3.20", Runtime: models.RuntimeGvisor}
	want := "alpine:3.20\x00\x00alpine:3.20\x00" + models.ImageDistributionExternalRegistry + "\x00" + models.RuntimeGvisor
	if got := k.KeyString(); got != want {
		t.Fatalf("KeyString = %q, want %q", got, want)
	}
	k.Variant = "  "
	if got := k.KeyString(); got != want {
		t.Fatalf("a blank variant changed the key: %q", got)
	}
	k.Variant = "c1000m-m1024-d10"
	if got := k.KeyString(); got == want || got != want+"\x00c1000m-m1024-d10" {
		t.Fatalf("a variant must make a key of its own: %q", got)
	}
}

type shapeGate struct{ seen []ParkShape }

func (g *shapeGate) CanPark(s ParkShape) bool { g.seen = append(g.seen, s); return true }
func (g *shapeGate) ParkReservation(string, ParkShape) error {
	return nil
}
func (g *shapeGate) ReleasePark(string) {}

// With ShapeOf, each slot is checked and reserved at its key's shape; without
// it, at the pool's one ParkShape.
func TestRefillReservesEachKeysShape(t *testing.T) {
	small := Key{Image: "alpine:3.20", Runtime: models.RuntimeGvisor, Variant: "small"}
	for _, tc := range []struct {
		name    string
		shapeOf func(Key) ParkShape
		want    ParkShape
	}{
		{"pool shape", nil, ParkShape{CPU: 1, MemoryMB: 1024}},
		{"key shape", func(k Key) ParkShape {
			if k.Variant == "small" {
				return ParkShape{CPU: 0.25, MemoryMB: 128}
			}
			return ParkShape{}
		}, ParkShape{CPU: 0.25, MemoryMB: 128}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := New(nil)
			p.SetDefaultDepth(1)
			p.PinTarget(small)
			gate := &shapeGate{}
			cfg := RefillConfig{ParkShape: ParkShape{CPU: 1, MemoryMB: 1024}, ShapeOf: tc.shapeOf}
			p.refillTick(context.Background(), cfg, &refillSpawner{}, gate)
			if len(gate.seen) != 1 || gate.seen[0] != tc.want {
				t.Fatalf("shapes checked = %+v, want [%+v]", gate.seen, tc.want)
			}
		})
	}
}
