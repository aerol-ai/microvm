package tap

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Seed reports a store failure instead of continuing the /30 walk. A
// closed store is the failure the wrapper can see; the "base IP is not
// IPv4" check after a successful parse is not reachable, because
// ParseCIDR's network address is IPv4 whenever the address itself is.
func TestSeedStoreError(t *testing.T) {
	st := newTestStore(t)
	p := New(st)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	err := p.Seed(context.Background(), SeedConfig{BaseCIDR: "172.16.0.0/24", PoolSize: 1}, time.Now())
	if err == nil || !strings.Contains(err.Error(), "seed slot") {
		t.Fatalf("Seed = %v", err)
	}
}
