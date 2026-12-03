package runtime

import (
	"context"
	"errors"
	"slices"
	"testing"
)

type recObserver struct{ known, released []string }

func (r *recObserver) AddressKnown(ip string)     { r.known = append(r.known, ip) }
func (r *recObserver) ReleasingAddress(ip string) { r.released = append(r.released, ip) }

// TestAddressObserverOnContext: the observer rides the context to the
// driver; without one, or for an empty address, the notifications are
// no-ops, so drivers call them unconditionally.
func TestAddressObserverOnContext(t *testing.T) {
	ctx := context.Background()
	if WithAddressObserver(ctx, nil) != ctx || AddressObserverFrom(ctx) != nil || AddressObserverFrom(nil) != nil { //nolint:staticcheck // nil-ctx tolerance is under test
		t.Fatal("no observer must leave the context alone and read back nil")
	}
	NotifyAddressKnown(ctx, "10.0.0.2")
	NotifyReleasingAddress(ctx, "10.0.0.2")
	o := &recObserver{}
	ctx = WithAddressObserver(ctx, o)
	if AddressObserverFrom(ctx) != o {
		t.Fatal("observer not carried")
	}
	NotifyAddressKnown(ctx, " 10.0.0.2 ")
	NotifyAddressKnown(ctx, "")
	NotifyReleasingAddress(ctx, "10.0.0.2")
	NotifyReleasingAddress(ctx, "  ")
	if !slices.Equal(o.known, []string{"10.0.0.2"}) || !slices.Equal(o.released, []string{"10.0.0.2"}) {
		t.Fatalf("known %v released %v", o.known, o.released)
	}
}

type recGate struct {
	recObserver
	waited int
	err    error
}

func (g *recGate) AddressReady(context.Context) error { g.waited++; return g.err }

// TestNotifyAddressReady: a gate is told the address and then waited on,
// and its error is the driver's; a plain observer is only told; an empty
// address waits on nothing.
func TestNotifyAddressReady(t *testing.T) {
	if err := NotifyAddressReady(context.Background(), "10.0.0.3"); err != nil {
		t.Fatal(err)
	}
	g := &recGate{}
	ctx := WithAddressObserver(context.Background(), g)
	if err := NotifyAddressReady(ctx, "10.0.0.3"); err != nil {
		t.Fatal(err)
	}
	if err := NotifyAddressReady(ctx, " "); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(g.known, []string{"10.0.0.3"}) || g.waited != 1 {
		t.Fatalf("known %v waited %d", g.known, g.waited)
	}
	g.err = errors.New("not attached")
	if err := NotifyAddressReady(ctx, "10.0.0.5"); !errors.Is(err, g.err) {
		t.Fatalf("the gate's error = %v", err)
	}
	o := &recObserver{}
	if err := NotifyAddressReady(WithAddressObserver(context.Background(), o), "10.0.0.4"); err != nil || !slices.Equal(o.known, []string{"10.0.0.4"}) {
		t.Fatalf("known %v, %v", o.known, err)
	}
}

type recOpener struct {
	recObserver
	opened int
	err    error
}

func (o *recOpener) OpenEgress(context.Context) error { o.opened++; return o.err }

// TestOpenEgress: an opener is asked and its error is the driver's; a
// plain observer, or none, needs nothing opened.
func TestOpenEgress(t *testing.T) {
	if err := OpenEgress(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := OpenEgress(WithAddressObserver(context.Background(), &recObserver{})); err != nil {
		t.Fatal(err)
	}
	o := &recOpener{}
	ctx := WithAddressObserver(context.Background(), o)
	if err := OpenEgress(ctx); err != nil || o.opened != 1 {
		t.Fatalf("opened %d, %v", o.opened, err)
	}
	o.err = errors.New("not attached")
	if err := OpenEgress(ctx); !errors.Is(err, o.err) || o.opened != 2 {
		t.Fatalf("the opener's error = %v", err)
	}
}
