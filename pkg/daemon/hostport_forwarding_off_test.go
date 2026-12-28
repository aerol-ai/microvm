package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/network/hostport"
	"github.com/aerol-ai/microvm/internal/rootclient"
	"github.com/aerol-ai/microvm/internal/service"
)

// kernelRules is an iptables stand-in holding the rules an earlier boot
// wrote. Clear only reads and deletes, so any other write fails the test.
// It stands in for conntrack too (flushConntrack): the real flush needs
// CAP_NET_ADMIN, which a CI runner's test process does not have.
type kernelRules struct {
	t      *testing.T
	mu     sync.Mutex
	chains map[string][]string // "table/chain" → specs
	failOn string
	log    *[]string // shared with the routing service, for the order
}

func newKernelRules(t *testing.T, log *[]string, hostPorts ...int) *kernelRules {
	k := &kernelRules{t: t, chains: map[string][]string{}, log: log}
	for _, hp := range hostPorts {
		c := fmt.Sprintf("-m comment --comment aerolvm-hp-%d", hp)
		k.chains["nat/"+hostport.ChainNAT] = append(k.chains["nat/"+hostport.ChainNAT],
			fmt.Sprintf("-p tcp -m tcp --dport %d %s -j DNAT --to-destination 10.0.0.5:%d", hp, c, hp))
		k.chains["nat/"+hostport.ChainPost] = append(k.chains["nat/"+hostport.ChainPost],
			fmt.Sprintf("-d 10.0.0.5/32 -p tcp -m tcp --dport %d %s -j MASQUERADE", hp, c))
		k.chains["filter/"+hostport.ChainFwd] = append(k.chains["filter/"+hostport.ChainFwd],
			fmt.Sprintf("-p tcp -m conntrack --ctstate DNAT --ctorigdstport %d %s -j ACCEPT", hp, c))
	}
	// A rule that is not ours stays.
	k.chains["nat/"+hostport.ChainNAT] = append(k.chains["nat/"+hostport.ChainNAT], "-p tcp -m tcp --dport 9 -j RETURN")
	return k
}

func (k *kernelRules) fail(op string) error {
	if k.failOn == op {
		return errors.New(op + " failed")
	}
	return nil
}

func (k *kernelRules) ChainExists(table, chain string) (bool, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	_, ok := k.chains[table+"/"+chain]
	return ok, k.fail("ChainExists")
}

func (k *kernelRules) List(table, chain string) ([]string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []string
	for _, r := range k.chains[table+"/"+chain] {
		out = append(out, "-A "+chain+" "+r)
	}
	return out, k.fail("List")
}

func (k *kernelRules) Delete(table, chain string, spec ...string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.fail("Delete"); err != nil {
		return err
	}
	key, want := table+"/"+chain, strings.Join(spec, " ")
	for i, r := range k.chains[key] {
		if r == want {
			k.chains[key] = slices.Delete(k.chains[key], i, i+1)
			*k.log = append(*k.log, "delete")
			return nil
		}
	}
	return errors.New("no such rule")
}

// flushConntrack logs the flush into the same list as the deletes. With
// failOn "Flush" it fails and logs nothing.
func (k *kernelRules) flushConntrack(hp int) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.fail("Flush"); err != nil {
		return err
	}
	*k.log = append(*k.log, fmt.Sprintf("flush %d", hp))
	return nil
}

func (k *kernelRules) write(op string) error {
	k.t.Errorf("a node with SB_HOSTPORT_FORWARDING=false called %s", op)
	return errors.New(op)
}

func (k *kernelRules) NewChain(string, string) error { return k.write("NewChain") }
func (k *kernelRules) Exists(string, string, ...string) (bool, error) {
	return false, k.write("Exists")
}
func (k *kernelRules) Insert(string, string, int, ...string) error { return k.write("Insert") }
func (k *kernelRules) Append(string, string, ...string) error      { return k.write("Append") }

// ours counts the rules of ours left.
func (k *kernelRules) ours() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	n := 0
	for _, rs := range k.chains {
		for _, r := range rs {
			if strings.Contains(r, "aerolvm-hp-") {
				n++
			}
		}
	}
	return n
}

// orderService is the service as it treats the forwarder (rollbackService),
// logging each call into the same list as the kernel's deletes.
type orderService struct {
	log *[]string
	fwd service.HostPortForwarder
}

func (s *orderService) StartIngressProxyRouting(_ context.Context, opts service.IngressRoutingOptions) (*service.IngressRouting, error) {
	*s.log = append(*s.log, "start")
	s.fwd = opts.Forwarder
	return (&fakeRoutingService{}).StartIngressProxyRouting(context.Background(), opts)
}

func (s *orderService) CommitIngressProxyRouting(context.Context, *service.IngressRouting, bool) error {
	*s.log = append(*s.log, "commit")
	return nil
}

func (s *orderService) RollbackIngressProxyRouting(_ context.Context, fwd service.HostPortForwarder) error {
	*s.log = append(*s.log, "rollback")
	if fwd != nil {
		return fwd.Reconcile(nil)
	}
	return nil
}

// flagOffNode sets this process's CAP_NET_ADMIN, iptables and conntrack for
// a test, so it never touches the host's.
func flagOffNode(t *testing.T, netAdmin bool, backend hostport.Backend, backendErr error) *int {
	t.Helper()
	built := 0
	oldCap, oldBackend, oldFlush, oldStale := processHasNetAdmin, newIPTablesBackend, flushConntrack, flushConntrackStale
	processHasNetAdmin = func() bool { return netAdmin }
	newIPTablesBackend = func() (hostport.Backend, error) { built++; return backend, backendErr }
	flushConntrack = func(hp int) error {
		t.Errorf("flushed conntrack for %d with no kernel stand-in", hp)
		return errors.New("no conntrack stand-in")
	}
	flushConntrackStale = func(hp int, _ []hostport.Target) error {
		t.Errorf("flushed stale conntrack flows for %d with no kernel stand-in", hp)
		return errors.New("no conntrack stand-in")
	}
	if k, ok := backend.(*kernelRules); ok {
		flushConntrack = k.flushConntrack
	}
	t.Cleanup(func() {
		processHasNetAdmin, newIPTablesBackend, flushConntrack, flushConntrackStale = oldCap, oldBackend, oldFlush, oldStale
	})
	return &built
}

// SB_HOSTPORT_FORWARDING=false on a pod without CAP_NET_ADMIN (a Kubernetes
// gateway, #1997): it could never write kernel rules, so it gets no
// forwarder and never touches iptables, whatever the flag and the marker
// say. A marker an earlier boot left (one whose commit failed at the
// iptables prune) then rolls back with no kernel step and is cleared,
// instead of failing on every boot.
func TestHostPortForwardingOffNeverBuildsAForwarder(t *testing.T) {
	built := flagOffNode(t, false, nil, errors.New("no iptables here"))
	for _, flag := range []bool{true, false} {
		for _, marker := range []bool{false, true} {
			cfg := config.Config{DBPath: filepath.Join(t.TempDir(), "state.db"), IngressProxyRouting: flag, HostPortForwardingOff: true}
			if marker {
				if err := os.WriteFile(ingressRoutingMarkerPath(cfg), []byte("true\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			rec := &levelRecorder{}
			if fwd := hostPortForwarderFor(context.Background(), cfg, nil, slog.New(rec)); fwd != nil {
				t.Fatalf("flag %v marker %v: forwarder %T built", flag, marker, fwd)
			}
			if w := rec.at(slog.LevelWarn); len(w) != 0 || *built != 0 {
				t.Fatalf("flag %v marker %v: warned %v, iptables built %d times", flag, marker, w, *built)
			}
		}
	}

	cfg := config.Config{DBPath: filepath.Join(t.TempDir(), "state.db"), HostPortForwardingOff: true}
	if err := os.WriteFile(ingressRoutingMarkerPath(cfg), []byte("true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	svc := &fakeRoutingService{}
	b := startIngressRouting(context.Background(), cfg, svc, hostPortForwarderFor(context.Background(), cfg, nil, slog.New(&levelRecorder{})), slog.New(&levelRecorder{}))
	if b.engaged() || strings.Join(svc.calls, ",") != "rollback" {
		t.Fatalf("calls = %v engaged = %v, want one rollback", svc.calls, b.engaged())
	}
	if readBypassMarker(ingressRoutingMarkerPath(cfg)) {
		t.Fatal("the marker stayed after a rollback with no kernel step")
	}
}

// SB_HOSTPORT_FORWARDING=false on a node that can write iptables, after a
// boot that forwarded (a machine ingress that turned the flag off, #2095
// review): that boot's DNAT rules would keep sending each host port to the
// owner it had then, and host ports are reused. They are removed before
// routing engages, or by the rollback when routing is off, and the marker
// is never cleared while they may remain: a failed removal keeps routing
// off and the marker set, for the next boot. The node writes no rule, no
// chain and no jump.
func TestHostPortForwardingOffRemovesAnEarlierBootsRules(t *testing.T) {
	for _, tc := range []struct {
		name       string
		routing    bool
		failOn     string
		backendErr error
		wantLog    string
		wantMarker bool
		wantLeft   int
		wantError  string
	}{
		{name: "routing on: removed, then engaged", routing: true,
			wantLog: "delete,delete,delete,delete,delete,delete,flush 22000,flush 22001,start,commit", wantMarker: true},
		{name: "routing off: the rollback removes them", routing: false,
			wantLog: "rollback,delete,delete,delete,delete,delete,delete,flush 22000,flush 22001", wantMarker: false},
		{name: "routing on, a delete fails: not engaged, marker kept", routing: true, failOn: "Delete",
			wantLog: "rollback", wantMarker: true, wantLeft: 6, wantError: "could not be removed"},
		{name: "routing off, a delete fails: marker kept", routing: false, failOn: "Delete",
			wantLog: "rollback", wantMarker: true, wantLeft: 6, wantError: "will retry next boot"},
		{name: "routing on, the chains cannot be read: marker kept", routing: true, failOn: "ChainExists",
			wantLog: "rollback", wantMarker: true, wantLeft: 6, wantError: "ChainExists failed"},
		{name: "routing on, no iptables: marker kept", routing: true, backendErr: errors.New("no iptables binary"),
			wantLog: "rollback", wantMarker: true, wantLeft: 6, wantError: "iptables is unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var log []string
			kernel := newKernelRules(t, &log, 22000, 22001)
			kernel.failOn = tc.failOn
			flagOffNode(t, true, kernel, tc.backendErr)
			cfg := config.Config{
				DBPath: filepath.Join(t.TempDir(), "state.db"), NodeRole: "ingress",
				IngressProxyRouting: tc.routing, HostPortForwardingOff: true,
			}
			marker := ingressRoutingMarkerPath(cfg)
			if err := os.WriteFile(marker, []byte("true\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			rec := &levelRecorder{}
			fwd := hostPortForwarderFor(context.Background(), cfg, nil, slog.New(rec))
			if _, ok := fwd.(staleRulesForwarder); !ok {
				t.Fatalf("forwarder %T, want staleRulesForwarder", fwd)
			}
			svc := &orderService{log: &log}
			b := startIngressRouting(context.Background(), cfg, svc, fwd, slog.New(rec))
			if b.engaged() {
				b.commit(context.Background(), svc, true)
			}
			if got := strings.Join(log, ","); got != tc.wantLog {
				t.Errorf("order %s, want %s", got, tc.wantLog)
			}
			if svc.fwd != nil {
				t.Errorf("routing engaged with forwarder %T, want none", svc.fwd)
			}
			if got := readBypassMarker(marker); got != tc.wantMarker {
				t.Errorf("marker %v, want %v", got, tc.wantMarker)
			}
			if got := kernel.ours(); got != tc.wantLeft {
				t.Errorf("%d rules of ours left, want %d", got, tc.wantLeft)
			}
			if len(kernel.chains["nat/"+hostport.ChainNAT]) == 0 {
				t.Error("the rule that is not ours went too")
			}
			errs := strings.Join(recordsWithAttrs(rec, slog.LevelError), "\n")
			if tc.wantError == "" && errs != "" || tc.wantError != "" && !strings.Contains(errs, tc.wantError) {
				t.Errorf("errors %q, want %q", errs, tc.wantError)
			}
		})
	}

	// No marker: no earlier boot engaged, so no rule can be there and
	// iptables is never built.
	built := flagOffNode(t, true, newKernelRules(t, new([]string)), nil)
	cfg := config.Config{DBPath: filepath.Join(t.TempDir(), "state.db"), IngressProxyRouting: true, HostPortForwardingOff: true}
	if fwd := hostPortForwarderFor(context.Background(), cfg, nil, slog.New(&levelRecorder{})); fwd != nil || *built != 0 {
		t.Fatalf("no marker: forwarder %T, iptables built %d times", fwd, *built)
	}
}

// A conntrack flush that fails is not lost (#2116). The rules are gone by
// then, so the next attempt finds nothing to remove. The marker stays, and
// the next boot flushes the same host ports before routing engages (or
// before the rollback clears the marker).
func TestHostPortForwardingOffRetriesAFailedFlush(t *testing.T) {
	for _, tc := range []struct {
		name       string
		routing    bool
		secondBoot string // the second boot's order
		marker     bool   // after the second boot
	}{
		{"routing on", true, "flush 22000,flush 22001,start,commit", true},
		{"routing off", false, "rollback,flush 22000,flush 22001", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var log []string
			kernel := newKernelRules(t, &log, 22000, 22001)
			cfg := config.Config{
				DBPath: filepath.Join(t.TempDir(), "state.db"), NodeRole: "ingress",
				IngressProxyRouting: tc.routing, HostPortForwardingOff: true,
			}
			marker := ingressRoutingMarkerPath(cfg)
			if err := os.WriteFile(marker, []byte("true\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			boot := func() string {
				log = log[:0]
				flagOffNode(t, true, kernel, nil)
				logger := slog.New(&levelRecorder{})
				svc := &orderService{log: &log}
				b := startIngressRouting(context.Background(), cfg, svc, hostPortForwarderFor(context.Background(), cfg, nil, logger), logger)
				if b.engaged() {
					b.commit(context.Background(), svc, true)
				}
				return strings.Join(log, ",")
			}

			kernel.failOn = "Flush"
			first := boot()
			if kernel.ours() != 0 {
				t.Fatalf("first boot (%s): %d rules of ours left, want them removed", first, kernel.ours())
			}
			if strings.Contains(first, "start") || !readBypassMarker(marker) {
				t.Fatalf("first boot (%s): marker %v; want routing not engaged and the marker kept while a flush is owed", first, readBypassMarker(marker))
			}

			kernel.failOn = ""
			if got := boot(); got != tc.secondBoot {
				t.Errorf("second boot: order %s, want %s", got, tc.secondBoot)
			}
			if got := readBypassMarker(marker); got != tc.marker {
				t.Errorf("second boot: marker %v, want %v", got, tc.marker)
			}
			if got := boot(); strings.Contains(got, "flush") {
				t.Errorf("third boot: order %s, want nothing owed", got)
			}
		})
	}
}

// The kernel forwarder takes the flushes an earlier boot could not finish,
// and says so. A bad owed file never stops the boot: its bad lines are
// logged and dropped. Once the flush works the file is gone.
func TestKernelForwarderTakesOwedFlushes(t *testing.T) {
	cfg := config.Config{DBPath: filepath.Join(t.TempDir(), "state.db")}
	if err := os.WriteFile(hostPortOwedPath(cfg), []byte("22000\nnot-a-port\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var log []string
	flagOffNode(t, true, newKernelRules(t, &log), nil)
	rec := &levelRecorder{}
	f, ok := newHostPortForwarder(t.Context(), cfg, slog.New(rec)).(*hostport.Forwarder)
	if !ok {
		t.Fatal("no kernel forwarder")
	}
	if got := f.Owed(); !slices.Equal(got, []int{22000}) {
		t.Fatalf("owed %v, want [22000]", got)
	}
	warns := strings.Join(recordsWithAttrs(rec, slog.LevelWarn), "\n")
	if !strings.Contains(warns, "not-a-port") || !strings.Contains(warns, "flushing them again") {
		t.Fatalf("warnings %q, want the bad line and the owed ports named", warns)
	}
	if err := f.Clear(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(log, ","); got != "flush 22000" {
		t.Fatalf("order %s, want flush 22000", got)
	}
	if _, err := os.Stat(hostPortOwedPath(cfg)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the owed file stayed: %v", err)
	}
}

// The kernel forwarder retries its owed flushes in the background for as
// long as the daemon runs (#2129), on both paths that build one: routing on
// (newHostPortForwarder) and SB_HOSTPORT_FORWARDING=false with rules to
// remove (staleHostPortRules).
func TestKernelForwarderRetriesOwedFlushes(t *testing.T) {
	type start struct {
		ctx context.Context
		f   *hostport.Forwarder
	}
	var starts []start
	prev := startOwedRetries
	startOwedRetries = func(ctx context.Context, f *hostport.Forwarder) { starts = append(starts, start{ctx, f}) }
	t.Cleanup(func() { startOwedRetries = prev })
	var log []string
	flagOffNode(t, true, newKernelRules(t, &log), nil)
	cfg := config.Config{DBPath: filepath.Join(t.TempDir(), "state.db")}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	ctx, cancel := context.WithCancel(t.Context())
	f, ok := newHostPortForwarder(ctx, cfg, logger).(*hostport.Forwarder)
	if !ok {
		t.Fatal("no kernel forwarder")
	}
	if len(starts) != 1 || starts[0].f != f {
		t.Fatalf("%d retry loops started, want 1 for the forwarder", len(starts))
	}
	cancel()
	if starts[0].ctx.Err() == nil {
		t.Fatal("the retry loop does not stop with the daemon's context")
	}

	if err := writeBypassMarker(ingressRoutingMarkerPath(cfg), true); err != nil {
		t.Fatal(err)
	}
	if _, ok := staleHostPortRules(t.Context(), cfg, nil, logger).(staleRulesForwarder); !ok {
		t.Fatal("no stale-rules forwarder with the marker set")
	}
	if len(starts) != 2 || starts[1].ctx.Err() != nil {
		t.Fatalf("%d retry loops started, want a second one for the stale rules", len(starts))
	}
}

// recordsWithAttrs is levelRecorder.at with each record's attributes.
func recordsWithAttrs(r *levelRecorder, min slog.Level) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, rec := range r.recs {
		if rec.Level < min {
			continue
		}
		line := rec.Message
		rec.Attrs(func(a slog.Attr) bool {
			line += " " + a.String()
			return true
		})
		out = append(out, line)
	}
	return out
}

// The forwarder under SB_HOSTPORT_FORWARDING=false writes nothing: only
// Reconcile(nil), the rollback's call, does anything.
func TestStaleRulesForwarderWritesNothing(t *testing.T) {
	cleared := 0
	f := staleRulesForwarder{clear: func() error { cleared++; return nil }}
	target := hostport.Target{Kind: hostport.Redirect, RedirectPort: 21215}
	for name, err := range map[string]error{
		"Ensure":          f.Ensure(22000, target),
		"Remove":          f.Remove(22000),
		"PruneUnasserted": f.PruneUnasserted(),
		"Reconcile(set)":  f.Reconcile(map[int]hostport.Target{22000: target}),
	} {
		if !errors.Is(err, errHostPortForwardingOff) {
			t.Errorf("%s = %v, want errHostPortForwardingOff", name, err)
		}
	}
	if err := f.Reconcile(nil); err != nil || cleared != 1 {
		t.Fatalf("Reconcile(nil) = %v, cleared %d times", err, cleared)
	}
}

// In privilege mode split the root helper wrote the rules, so it removes
// them; a helper that does not forward host ports cannot, and the marker
// stays.
func TestHostPortForwardingOffSplit(t *testing.T) {
	flagOffNode(t, false, nil, errors.New("sandboxd has no iptables rights in split"))
	dir, err := os.MkdirTemp("/tmp", "hs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{DBPath: filepath.Join(t.TempDir(), "state.db"), NodeRole: "ingress", IngressProxyRouting: true, HostPortForwardingOff: true}
	if err := os.WriteFile(ingressRoutingMarkerPath(cfg), []byte("true\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	sock := filepath.Join(dir, "new", "sock", "root.sock")
	splitHelper(t, sock)
	helper := rootclient.New(rootclient.Config{Socket: sock, HelperUID: uint32(os.Getuid())})
	t.Cleanup(func() { _ = helper.Close() })
	if fwd, ok := hostPortForwarderFor(context.Background(), cfg, helper, slog.New(&levelRecorder{})).(staleRulesForwarder); !ok {
		t.Fatalf("split forwarder %T, want staleRulesForwarder", fwd)
	}

	old := filepath.Join(dir, "old", "sock", "root.sock")
	olderHelper(t, old)
	older := rootclient.New(rootclient.Config{Socket: old, HelperUID: uint32(os.Getuid())})
	t.Cleanup(func() { _ = older.Close() })
	rec := &levelRecorder{}
	fwd := hostPortForwarderFor(context.Background(), cfg, older, slog.New(rec))
	var log []string
	svc := &orderService{log: &log}
	if b := startIngressRouting(context.Background(), cfg, svc, fwd, slog.New(rec)); b.engaged() {
		t.Fatal("engaged while the helper cannot remove the rules")
	}
	if !readBypassMarker(ingressRoutingMarkerPath(cfg)) || strings.Join(log, ",") != "rollback" {
		t.Fatalf("marker %v, calls %v; want the marker kept after one rollback attempt", readBypassMarker(ingressRoutingMarkerPath(cfg)), log)
	}

	// A helper that is not there at all, with no marker: nothing to remove.
	cfg.DBPath = filepath.Join(t.TempDir(), "state.db")
	if fwd := hostPortForwarderFor(context.Background(), cfg, older, slog.New(&levelRecorder{})); fwd != nil {
		t.Fatalf("no marker: %T", fwd)
	}
}

// capEffHas reads CAP_NET_ADMIN (bit 12) from /proc/self/status's CapEff.
func TestCapEffHas(t *testing.T) {
	for status, want := range map[string]bool{
		"Name:\tsandboxd\nCapEff:\t000001ffffffffff\n":           true, // root
		"CapInh:\t0000000000000000\nCapEff:\t0000000000001000\n": true,
		"CapEff:\t00000000a80425fb\n":                            false, // Docker's default set
		"CapEff:\t0000000000000000\n":                            false, // a non-root pod
		"CapEff:\tnot-hex\n":                                     false,
		"Name:\tsandboxd\n":                                      false,
	} {
		if got := capEffHas(status, capNetAdmin); got != want {
			t.Errorf("capEffHas(%q) = %v, want %v", status, got, want)
		}
	}
	// The real reader: what /proc says, or false where there is none.
	status, err := os.ReadFile("/proc/self/status")
	if want := err == nil && capEffHas(string(status), capNetAdmin); processHasNetAdmin() != want {
		t.Fatalf("processHasNetAdmin = %v, want %v", !want, want)
	}
}
