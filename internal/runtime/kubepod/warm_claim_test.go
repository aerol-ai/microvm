package kubepod

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/pool/kubepodpool"
)

// Each way a claim can fail before anything of the sandbox reaches the pod
// leaves the sandbox unbound and the pod no longer parked: the create goes
// cold, and the slot is let go.
func TestClaimRefusals(t *testing.T) {
	t.Run("the pod cannot be read", func(t *testing.T) {
		f := newFakeAPI(t)
		f.setKubelet(uniqueIPKubelet())
		d, pool, _ := warmDriver(t, f, nil)
		slot := park(t, d, pool, defaultKey(d))
		want, _ := d.renderPod(warmReq, testID)
		f.setFail("GET /api/v1/namespaces/"+testNS+"/pods/"+slot.ContainerID, 500, true)
		if _, err := d.claim(context.Background(), slot, want, testID); err == nil {
			t.Fatal("claim of a pod that cannot be read")
		}
		if _, claimed := d.claimOf(slot.ContainerID); claimed {
			t.Fatal("bound")
		}
	})
	t.Run("the sandbox was claimed meanwhile", func(t *testing.T) {
		f := newFakeAPI(t)
		f.setKubelet(uniqueIPKubelet())
		d, pool, _ := warmDriver(t, f, nil)
		slot := park(t, d, pool, defaultKey(d))
		want, _ := d.renderPod(warmReq, testID)
		d.warmMu.Lock()
		d.claimed[testID] = parkNamePrefix + "0000000000000077"
		d.warmMu.Unlock()
		if _, err := d.claim(context.Background(), slot, want, testID); err == nil {
			t.Fatal("a sandbox was claimed twice")
		}
		if got := d.ParkedAddresses(); len(got) != 1 {
			t.Fatalf("a refused claim took the pod out of the parked set: %v", got)
		}
	})
	t.Run("the claim record cannot be written", func(t *testing.T) {
		f := newFakeAPI(t)
		f.setKubelet(uniqueIPKubelet())
		d, pool, _ := warmDriver(t, f, nil)
		slot := park(t, d, pool, defaultKey(d))
		want, _ := d.renderPod(warmReq, testID)
		if err := os.Chmod(d.cfg.SpecDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(d.cfg.SpecDir, 0o700) })
		if _, err := d.claim(context.Background(), slot, want, testID); err == nil {
			t.Skip("the spec folder is writable here (running as root?)")
		}
		if _, claimed := d.claimOf(slot.ContainerID); claimed || d.podFor(testID) != testID {
			t.Fatal("a claim whose record failed is still bound")
		}
	})
}

// flakyPool is a pool whose queue says yes and then has nothing: another
// create took the last slot between the two calls.
type flakyPool struct {
	WarmPool
	misses int
}

func (p *flakyPool) HasReady(kubepodpool.Key) bool { return true }
func (p *flakyPool) Acquire(context.Context, kubepodpool.Key, string) (*kubepodpool.ParkedSlot, error) {
	p.misses++
	return nil, kubepodpool.ErrNoSlot
}

func TestWarmRaceForTheLastSlotGoesCold(t *testing.T) {
	f := newFakeAPI(t)
	f.setKubelet(uniqueIPKubelet())
	d := newTestDriver(t, f, nil)
	p := &flakyPool{}
	d.SetWarmPool(p, nil)
	st, err := d.Create(context.Background(), warmReq, testID, "tok", nil)
	if err != nil || st.ContainerID != testPod || p.misses != 1 {
		t.Fatalf("Create = %+v, %v (acquires %d)", st, err, p.misses)
	}
}

// A slot let go whose pod cannot be deleted stays the pool's to retry, its
// capacity held until the pod is gone.
func TestDiscardedSlotThatCannotBeDeletedIsRetried(t *testing.T) {
	f := newFakeAPI(t)
	f.setKubelet(uniqueIPKubelet())
	d, pool, _ := warmDriver(t, f, nil)
	slot := park(t, d, pool, defaultKey(d))
	f.setFail("DELETE ", 500, false)
	taken, err := pool.Acquire(context.Background(), slot.Key, "")
	if err != nil || taken.ID != slot.ID {
		t.Fatalf("Acquire = %+v, %v", taken, err)
	}
	d.discardSlot(context.Background(), pool, taken)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if n, _ := pool.PendingDestroys(); n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the failed teardown was not handed to the pool")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestSandboxOfAndDefaultProof(t *testing.T) {
	d := newTestDriver(t, newFakeAPI(t), nil)
	if id, ok := d.sandboxOf(&Pod{Metadata: ObjectMeta{Name: "sb-plain"}}); id != "sb-plain" || !ok {
		t.Fatalf("a pod with no annotation = %q, %v", id, ok)
	}
	if id, ok := d.sandboxOf(&Pod{Metadata: ObjectMeta{Name: parkNamePrefix + "1"}}); ok || id != "" {
		t.Fatalf("a parked pod = %q, %v", id, ok)
	}
	// The proof a park runs by default is the pinned link's: a pod with no
	// address yet cannot be proved.
	if err := d.parkProve(context.Background(), parkNamePrefix+"1", "", ""); err == nil {
		t.Fatal("a pod with no address was proved")
	}
}

func TestNewRefusesAnUnreadableSpecFolder(t *testing.T) {
	cfg := testConfig(t)
	if err := os.Chmod(cfg.SpecDir, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(cfg.SpecDir, 0o700) })
	if _, err := New(cfg, newFakeAPI(t).client(), nil); err == nil {
		if os.Geteuid() == 0 {
			t.Skip("root reads any folder")
		}
		t.Fatal("New read claims from a folder it cannot list")
	}
}
