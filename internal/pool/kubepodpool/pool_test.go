package kubepodpool

import (
	"context"
	"expvar"
	"testing"

	"github.com/aerol-ai/microvm/pkg/models"
)

func TestVariantRoundTrip(t *testing.T) {
	cases := []struct {
		cpu      float64
		mem, dsk int
		nonRoot  bool
		want     string
	}{
		{1, 1024, 10, false, "c1000m-m1024-d10"},
		{0, 0, 0, false, "c1000m-m1024-d0"},
		{2.007, 512, 4, true, "c2007m-m512-d4-nonroot"},
		{0.0001, 64, -3, false, "c1m-m64-d0"},
	}
	for _, tc := range cases {
		v := VariantOf(tc.cpu, tc.mem, tc.dsk, tc.nonRoot)
		if got := v.String(); got != tc.want {
			t.Errorf("VariantOf(%v,%d,%d,%v) = %q, want %q", tc.cpu, tc.mem, tc.dsk, tc.nonRoot, got, tc.want)
		}
		back, err := ParseVariant(tc.want)
		if err != nil || back != v {
			t.Errorf("ParseVariant(%q) = %+v, %v; want %+v", tc.want, back, err, v)
		}
	}
}

func TestParseVariantRefusesWhatStringNeverWrites(t *testing.T) {
	for _, s := range []string{
		"", "c1000m-m1024", "c1000-m1024-d10", "x1000m-m1024-d10", "c0m-m1024-d10",
		"c1000m-m0-d10", "c1000m-m1024-d-1", "c01000m-m1024-d10", "c1000m-m1024-d10-root",
		"c1000m-m99999999999-d10", "c1000m-m1024-dx", "c+1000m-m1024-d10",
	} {
		if v, err := ParseVariant(s); err == nil {
			t.Errorf("ParseVariant(%q) = %+v, want an error", s, v)
		}
	}
}

// A create and the pod it would get share one key: the size the service
// filled in, the runtime it resolved, and the non-root rule.
func TestKeyOf(t *testing.T) {
	req := models.CreateSandboxRequest{Image: " alpine:3.20 ", CPU: 1, MemoryMB: 1024, DiskGB: 10}
	k := KeyOf(req, models.RuntimeGvisor)
	if k.Image != "alpine:3.20" || k.Runtime != models.RuntimeGvisor || k.Variant != "c1000m-m1024-d10" {
		t.Fatalf("KeyOf = %+v", k)
	}
	req.RequireNonRootUser = true
	if nr := KeyOf(req, models.RuntimeGvisor); nr.KeyString() == k.KeyString() {
		t.Fatal("a non-root create shares a key with a create that may run as root")
	}
	req.RequireNonRootUser, req.MemoryMB = false, 2048
	if big := KeyOf(req, models.RuntimeGvisor); big.KeyString() == k.KeyString() {
		t.Fatal("two sizes share a key")
	}
}

func TestShapeOf(t *testing.T) {
	k := KeyOf(models.CreateSandboxRequest{Image: "alpine", CPU: 0.5, MemoryMB: 256, DiskGB: 2}, models.RuntimeGvisor)
	if got := ShapeOf(k); got != (ParkShape{CPU: 0.5, MemoryMB: 256, DiskGB: 2, Runtime: models.RuntimeGvisor}) {
		t.Fatalf("ShapeOf = %+v", got)
	}
	k.Variant = "garbage"
	if got := ShapeOf(k); got != (ParkShape{CPU: models.DefaultCPU, MemoryMB: models.DefaultMemoryMB, DiskGB: models.DefaultDiskGB, Runtime: models.RuntimeGvisor}) {
		t.Fatalf("ShapeOf(unreadable) = %+v", got)
	}
}

// The pool counts into its own aerolvm_kubepod_pool_* series.
func TestNewCountsIntoItsOwnSeries(t *testing.T) {
	p := New(nil)
	hits := expvar.Get("aerolvm_kubepod_pool_misses_total").(*expvar.Int)
	before := hits.Value()
	if _, err := p.Acquire(context.Background(), KeyOf(models.CreateSandboxRequest{Image: "alpine"}, models.RuntimeGvisor), ""); err != ErrNoSlot {
		t.Fatalf("Acquire on an empty pool = %v", err)
	}
	if hits.Value() != before+1 {
		t.Fatalf("misses %d -> %d", before, hits.Value())
	}
}
