package taphost

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/internal/network/hostnet"
)

// recordingRun is the test seam Host.run takes. Records every invocation
// and lets each test inject a per-invocation response. Indexed by call
// order rather than (cmd,args) so a test that expects "tuntap add fails
// with already-exists then continues" can be expressed linearly.
type recordingRun struct {
	mu    sync.Mutex
	calls []runRecord
	plan  []runReply // popped in order
}

type runRecord struct {
	name string
	args []string
}

type runReply struct {
	out []byte
	err error
}

func (r *recordingRun) fn(_ context.Context, name string, args ...string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := append([]string(nil), args...)
	r.calls = append(r.calls, runRecord{name: name, args: cp})
	if len(r.plan) == 0 {
		return nil, nil
	}
	reply := r.plan[0]
	r.plan = r.plan[1:]
	return reply.out, reply.err
}

func newHostWithRun(r *recordingRun) *Host {
	return &Host{IPCmd: "/test/ip", run: r.fn, rpFilter: func(string) error { return nil }, ipv6Off: func(string) error { return nil }}
}

// TestEnsure_HappyPath confirms the four-step sequence (tuntap add,
// addr add, link set up, static neighbor) runs in order with the
// expected argv. The test pins the argv shape because operators
// reading log lines rely on it; reordering or changing the words
// breaks runbook copy-paste.
func TestEnsure_HappyPath(t *testing.T) {
	r := &recordingRun{}
	h := newHostWithRun(r)

	slot := Slot{
		TapName:  "fctap-1",
		CIDR:     "172.16.0.0/30",
		HostIP:   "172.16.0.1",
		GuestIP:  "172.16.0.2",
		VsockCID: 3,
	}
	if err := h.Ensure(context.Background(), slot); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	if len(r.calls) != 4 {
		t.Fatalf("expected 4 ip calls, got %d (%+v)", len(r.calls), r.calls)
	}
	want := [][]string{
		{"tuntap", "add", "fctap-1", "mode", "tap"},
		{"addr", "add", "172.16.0.1/30", "dev", "fctap-1"},
		{"link", "set", "fctap-1", "up"},
		{"neigh", "replace", "172.16.0.2", "lladdr", "02:00:00:00:00:03", "dev", "fctap-1", "nud", "permanent"},
	}
	for i, w := range want {
		if !equalStrings(r.calls[i].args, w) {
			t.Errorf("call %d argv mismatch: got %v want %v", i, r.calls[i].args, w)
		}
	}
}

// TestEnsure_IdempotentOnAlreadyExists confirms that an "ip tuntap add"
// failure with the "File exists" diagnostic is treated as success — the
// daemon-restart-mid-create path depends on this so the slot's already-
// realized device doesn't trip us up.
func TestEnsure_IdempotentOnAlreadyExists(t *testing.T) {
	r := &recordingRun{
		plan: []runReply{
			// tuntap add: device already there.
			{out: []byte("RTNETLINK answers: File exists\n"), err: errors.New("exit 2")},
			// addr add: idempotent.
			{out: []byte("RTNETLINK answers: File exists\n"), err: errors.New("exit 2")},
			// link set up: clean.
			{},
		},
	}
	h := newHostWithRun(r)
	slot := Slot{TapName: "fctap-2", CIDR: "172.16.0.4/30", HostIP: "172.16.0.5"}
	if err := h.Ensure(context.Background(), slot); err != nil {
		t.Errorf("Ensure should be idempotent on 'File exists'; got %v", err)
	}
	if len(r.calls) != 3 {
		t.Errorf("expected 3 calls (idempotent steps still ran), got %d", len(r.calls))
	}
}

func TestEnsure_NeighborFailureBubbles(t *testing.T) {
	r := &recordingRun{
		plan: []runReply{
			{},
			{},
			{},
			{out: []byte("RTNETLINK answers: Operation not permitted"), err: errors.New("exit 1")},
		},
	}
	h := newHostWithRun(r)
	slot := Slot{
		TapName:  "fctap-neigh",
		CIDR:     "172.16.0.0/30",
		HostIP:   "172.16.0.1",
		GuestIP:  "172.16.0.2",
		VsockCID: 257,
	}
	err := h.Ensure(context.Background(), slot)
	if err == nil {
		t.Fatal("expected neighbor failure to bubble")
	}
	if !contains(err.Error(), "neigh replace 172.16.0.2 dev fctap-neigh") {
		t.Errorf("error should mention neighbor command; got %v", err)
	}
}

func TestEnsure_UsesExplicitGuestMACForNeighbor(t *testing.T) {
	r := &recordingRun{}
	h := newHostWithRun(r)
	slot := Slot{
		TapName:  "fctap-snap",
		CIDR:     "172.16.0.40/30",
		HostIP:   "172.16.0.41",
		GuestIP:  "172.16.0.42",
		VsockCID: 13,
		GuestMAC: "02:00:00:00:00:03",
	}
	if err := h.Ensure(context.Background(), slot); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	got := r.calls[len(r.calls)-1].args
	want := []string{"neigh", "replace", "172.16.0.42", "lladdr", "02:00:00:00:00:03", "dev", "fctap-snap", "nud", "permanent"}
	if !equalStrings(got, want) {
		t.Fatalf("neighbor argv = %v, want %v", got, want)
	}
}

func TestEnsure_SkipsNeighborWhenCIDIsReservedAndNoMAC(t *testing.T) {
	r := &recordingRun{}
	h := newHostWithRun(r)
	slot := Slot{
		TapName:  "fctap-no-neigh",
		CIDR:     "172.16.1.0/30",
		HostIP:   "172.16.1.1",
		GuestIP:  "172.16.1.2",
		VsockCID: 2,
	}
	if err := h.Ensure(context.Background(), slot); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	if len(r.calls) != 3 {
		t.Fatalf("expected 3 calls without neigh replace, got %d", len(r.calls))
	}
}

// TestEnsure_AddrAddFailureBubbles confirms a non-idempotent addr-add
// failure surfaces verbatim — operator needs the `ip` output to diagnose
// (most commonly: missing CAP_NET_ADMIN on the daemon).
func TestEnsure_AddrAddFailureBubbles(t *testing.T) {
	r := &recordingRun{
		plan: []runReply{
			{}, // tuntap add ok
			{out: []byte("RTNETLINK answers: Operation not permitted"), err: errors.New("exit 1")},
		},
	}
	h := newHostWithRun(r)
	slot := Slot{TapName: "fctap-3", CIDR: "172.16.0.8/30", HostIP: "172.16.0.9"}
	err := h.Ensure(context.Background(), slot)
	if err == nil {
		t.Fatal("expected addr-add failure to bubble")
	}
	// Two calls — link set up should NOT have run (we failed before then).
	if len(r.calls) != 2 {
		t.Errorf("expected 2 calls (no link-up after failure), got %d", len(r.calls))
	}
	// The verbatim stderr substring is the operator-actionable bit.
	if !contains(err.Error(), "Operation not permitted") {
		t.Errorf("error should include ip stderr; got %v", err)
	}
}

// TestEnsure_ValidatesSlot rejects empty TapName / HostIP / CIDR before
// any exec. Cheaper than waiting for `ip` to complain, and these are
// programmer errors anyway (a malformed Slot from the pool).
func TestEnsure_ValidatesSlot(t *testing.T) {
	r := &recordingRun{}
	h := newHostWithRun(r)
	cases := []Slot{
		{},
		{TapName: "fctap-4"},
		{TapName: "fctap-4", HostIP: "172.16.0.1"},
	}
	for i, slot := range cases {
		if err := h.Ensure(context.Background(), slot); err == nil {
			t.Errorf("case %d: expected validation error for slot=%+v", i, slot)
		}
	}
	if len(r.calls) != 0 {
		t.Errorf("validation should not exec anything; calls=%d", len(r.calls))
	}
}

func TestHostHelpers(t *testing.T) {
	t.Run("new_host_and_ip_binary", func(t *testing.T) {
		h := NewHost("")
		if h == nil {
			t.Fatal("NewHost returned nil")
		}
		if got := h.ipBinary(); got != "ip" {
			t.Fatalf("ipBinary() = %q, want ip", got)
		}
		h = NewHost("/usr/sbin/ip")
		if got := h.ipBinary(); got != "/usr/sbin/ip" {
			t.Fatalf("ipBinary() = %q, want /usr/sbin/ip", got)
		}
	})

	t.Run("exec_uses_run_seam", func(t *testing.T) {
		r := &recordingRun{plan: []runReply{{out: []byte("ok")}}}
		h := newHostWithRun(r)
		out, err := h.exec(context.Background(), "link", "show", "fctap-x")
		if err != nil {
			t.Fatalf("exec() error = %v", err)
		}
		if string(out) != "ok" {
			t.Fatalf("exec() output = %q, want ok", string(out))
		}
		if len(r.calls) != 1 || r.calls[0].name != "/test/ip" {
			t.Fatalf("calls = %+v, want one /test/ip invocation", r.calls)
		}
	})

	t.Run("exec_falls_back_to_command_context", func(t *testing.T) {
		h := &Host{IPCmd: "/usr/bin/true"}
		if out, err := h.exec(context.Background()); err != nil || len(out) != 0 {
			t.Fatalf("exec(true) out=%q err=%v", string(out), err)
		}

		h = &Host{IPCmd: "/usr/bin/false"}
		if _, err := h.exec(context.Background()); err == nil {
			t.Fatal("exec(false) should fail")
		}
	})

	t.Run("guest_mac_from_slot", func(t *testing.T) {
		if got := guestMACFromSlot(Slot{VsockCID: 0x010203}); got != "02:00:00:01:02:03" {
			t.Fatalf("guestMACFromSlot() = %q, want 02:00:00:01:02:03", got)
		}
	})
}

// TestRemove_HappyPath confirms `ip link delete` is issued with the
// right argv.
func TestRemove_HappyPath(t *testing.T) {
	r := &recordingRun{}
	h := newHostWithRun(r)
	if err := h.Remove(context.Background(), "fctap-5"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if len(r.calls) != 1 {
		t.Fatalf("expected 1 call, got %d", len(r.calls))
	}
	if !equalStrings(r.calls[0].args, []string{"link", "delete", "fctap-5"}) {
		t.Errorf("argv mismatch: %v", r.calls[0].args)
	}
}

func TestEnsureAndRemoveAdditionalFailures(t *testing.T) {
	t.Run("link_set_failure_bubbles", func(t *testing.T) {
		r := &recordingRun{
			plan: []runReply{
				{},
				{},
				{out: []byte("permission denied"), err: errors.New("exit 1")},
			},
		}
		h := newHostWithRun(r)
		slot := Slot{TapName: "fctap-8", CIDR: "172.16.0.12/30", HostIP: "172.16.0.13"}
		err := h.Ensure(context.Background(), slot)
		if err == nil || !contains(err.Error(), "permission denied") {
			t.Fatalf("Ensure() err = %v, want permission denied", err)
		}
		if len(r.calls) != 3 {
			t.Fatalf("calls = %d, want 3", len(r.calls))
		}
	})

	t.Run("remove_rejects_empty_name", func(t *testing.T) {
		h := newHostWithRun(&recordingRun{})
		if err := h.Remove(context.Background(), ""); err == nil {
			t.Fatal("Remove(empty) err = nil, want error")
		}
	})
}

func TestExistsAndMissingMatchers(t *testing.T) {
	for _, tc := range []struct {
		name string
		fn   func([]byte) bool
		in   string
		want bool
	}{
		{name: "exists_busy", fn: looksLikeExists, in: "Device or resource busy", want: true},
		{name: "exists_already", fn: looksLikeExists, in: "already exists", want: true},
		{name: "exists_false", fn: looksLikeExists, in: "permission denied", want: false},
		{name: "missing_no_such_device", fn: looksLikeMissing, in: "No such device", want: true},
		{name: "missing_does_not_exist", fn: looksLikeMissing, in: "does not exist", want: true},
		{name: "missing_false", fn: looksLikeMissing, in: "resource busy", want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.fn([]byte(tc.in)); got != tc.want {
				t.Fatalf("matcher(%q) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

// TestRemove_IdempotentOnMissing confirms a "Cannot find device" error
// from `ip link delete` is treated as success — Destroy after a previous
// Remove (or after a host restart that already cleaned the device) must
// not surface a spurious error.
func TestRemove_IdempotentOnMissing(t *testing.T) {
	r := &recordingRun{
		plan: []runReply{
			{out: []byte("Cannot find device \"fctap-6\""), err: errors.New("exit 1")},
		},
	}
	h := newHostWithRun(r)
	if err := h.Remove(context.Background(), "fctap-6"); err != nil {
		t.Errorf("Remove should be idempotent on missing device; got %v", err)
	}
}

// TestRemove_OtherFailureBubbles confirms a non-missing failure (e.g.
// device busy because a child namespace still references it) is
// surfaced — that's a real problem the operator must see.
func TestRemove_OtherFailureBubbles(t *testing.T) {
	r := &recordingRun{
		plan: []runReply{
			{out: []byte("RTNETLINK answers: Device or resource busy"), err: errors.New("exit 1")},
		},
	}
	h := newHostWithRun(r)
	if err := h.Remove(context.Background(), "fctap-7"); err == nil {
		t.Errorf("expected Remove to surface non-missing failure")
	}
}

// TestHostAddrCIDR pins the IP+mask synthesis. The kernel rejects
// addresses with the wrong mask shape; this is the math step we cannot
// afford to get wrong.
func TestHostAddrCIDR(t *testing.T) {
	cases := []struct {
		hostIP string
		cidr   string
		want   string
		ok     bool
	}{
		{"172.16.0.1", "172.16.0.0/30", "172.16.0.1/30", true},
		{"10.0.0.5", "10.0.0.4/30", "10.0.0.5/30", true},
		{"172.16.0.1", "no-slash", "", false},
	}
	for _, c := range cases {
		got, err := hostAddrCIDR(c.hostIP, c.cidr)
		if c.ok && err != nil {
			t.Errorf("hostAddrCIDR(%q,%q): unexpected error %v", c.hostIP, c.cidr, err)
		}
		if !c.ok && err == nil {
			t.Errorf("hostAddrCIDR(%q,%q): expected error", c.hostIP, c.cidr)
		}
		if got != c.want {
			t.Errorf("hostAddrCIDR(%q,%q) = %q want %q", c.hostIP, c.cidr, got, c.want)
		}
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && (haystack == needle ||
		(len(haystack) > len(needle) && (indexOf(haystack, needle) >= 0)))
}

func indexOf(haystack, needle string) int {
outer:
	for i := 0; i+len(needle) <= len(haystack); i++ {
		for j := 0; j < len(needle); j++ {
			if haystack[i+j] != needle[j] {
				continue outer
			}
		}
		return i
	}
	return -1
}

// TestEnsureRPFilter (egress Phase 4): strict reverse-path filtering is
// part of bringing a TAP up, and a failure fails the Ensure.
func TestEnsureRPFilter(t *testing.T) {
	r := &recordingRun{}
	var got []string
	h := &Host{IPCmd: "/test/ip", run: r.fn, rpFilter: func(tap string) error { got = append(got, tap); return nil }, ipv6Off: func(string) error { return nil }}
	slot := Slot{TapName: "fctap7", HostIP: "172.16.0.29", GuestIP: "172.16.0.30", CIDR: "172.16.0.28/30"}
	if err := h.Ensure(context.Background(), slot); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "fctap7" {
		t.Fatalf("rp_filter calls = %v", got)
	}
	h.rpFilter = func(string) error { return errors.New("read-only /proc") }
	if err := h.Ensure(context.Background(), slot); err == nil {
		t.Fatal("a failed rp_filter must fail the Ensure")
	}
}

// TestEnsureDisablesIPv6BeforeLinkUp is the regression test for the guest
// to host link-local path: IPv6 goes off on the host end of every TAP right
// after it is created, before the address and before the link is up, so the
// host never gets an fe80 address a guest could reach. A failure fails the
// Ensure (the caller's cleanup removes the TAP).
func TestEnsureDisablesIPv6BeforeLinkUp(t *testing.T) {
	var events []string
	run := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		events = append(events, "ip "+strings.Join(args, " "))
		return nil, nil
	}
	h := &Host{
		IPCmd:    "/test/ip",
		run:      run,
		rpFilter: func(string) error { return nil },
		ipv6Off:  func(tap string) error { events = append(events, "ipv6-off "+tap); return nil },
	}
	slot := Slot{TapName: "fctap3", HostIP: "172.16.0.13", GuestIP: "172.16.0.14", CIDR: "172.16.0.12/30", VsockCID: 5}
	if err := h.Ensure(context.Background(), slot); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"ip tuntap add fctap3 mode tap",
		"ipv6-off fctap3",
		"ip addr add 172.16.0.13/30 dev fctap3",
		"ip link set fctap3 up",
	}
	if len(events) < len(want) {
		t.Fatalf("events = %v", events)
	}
	for i, w := range want {
		if events[i] != w {
			t.Fatalf("event %d = %q, want %q (all: %v)", i, events[i], w, events)
		}
	}

	// Re-running Ensure on an existing TAP (a restart mid-create) turns it
	// off again: idempotent, never skipped.
	events = nil
	if err := h.Ensure(context.Background(), slot); err != nil {
		t.Fatal(err)
	}
	if len(events) < 2 || events[1] != "ipv6-off fctap3" {
		t.Fatalf("second Ensure events = %v", events)
	}

	events = nil
	h.ipv6Off = func(string) error { return errors.New("read-only /proc") }
	err := h.Ensure(context.Background(), slot)
	if err == nil || !strings.Contains(err.Error(), "disable ipv6 on fctap3") {
		t.Fatalf("Ensure err = %v, want the ipv6 failure", err)
	}
	for _, e := range events {
		if strings.HasPrefix(e, "ip link set") {
			t.Fatalf("link brought up after the ipv6 step failed: %v", events)
		}
	}
}

// The production default is hostnet.DisableIPv6OnLink: on a host without
// IPv6 (no /proc/sys/net/ipv6) it is a no-op, so Ensure still succeeds.
func TestEnsureDefaultIPv6Off(t *testing.T) {
	h := &Host{IPCmd: "/test/ip", run: func(context.Context, string, ...string) ([]byte, error) { return nil, nil }, rpFilter: func(string) error { return nil }}
	err := h.Ensure(context.Background(), Slot{TapName: "fctap-unit-x", HostIP: "172.16.0.1", CIDR: "172.16.0.0/30"})
	if hostnet.HostHasIPv6() {
		// A Linux host with IPv6: the made-up TAP has no /proc entry.
		if err == nil {
			t.Fatal("a TAP with no /proc/sys/net/ipv6 entry must fail on a host with IPv6")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
}

// A TAP for a jailed Firecracker is made for the jailer's user and group:
// without CAP_NET_ADMIN a process attaches only to a TAP it owns.
func TestEnsure_OwnedByTheJailer(t *testing.T) {
	r := &recordingRun{}
	h := newHostWithRun(r)
	h.Owner = &Owner{UID: 990, GID: 991}
	slot := Slot{TapName: "fctap-1", CIDR: "172.16.0.0/30", HostIP: "172.16.0.1", GuestIP: "172.16.0.2", VsockCID: 3}
	if err := h.Ensure(context.Background(), slot); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	if want := []string{"tuntap", "add", "fctap-1", "mode", "tap", "user", "990", "group", "991"}; len(r.calls) == 0 || !equalStrings(r.calls[0].args, want) {
		t.Fatalf("tuntap add = %v, want %v", r.calls[0].args, want)
	}
}

// A TAP an earlier VM left, made for another user than the jailer's now
// (one from before sandboxd moved the jailer off uid 1000, kept by a
// teardown that failed), is made again for the jailer's user: the jailed
// VM could attach only to a TAP it owns. One made for the jailer's user,
// or whose owner cannot be read, is kept; a TAP made fresh reads nothing.
func TestEnsure_RemakesATapMadeForAnotherUser(t *testing.T) {
	exists := runReply{out: []byte("ioctl(TUNSETIFF): Device or resource busy\n"), err: errors.New("exit 1")}
	add := []string{"tuntap", "add", "fctap-1", "mode", "tap", "user", "998", "group", "998"}
	slot := Slot{TapName: "fctap-1", CIDR: "172.16.0.0/30", HostIP: "172.16.0.1"}
	for _, tc := range []struct {
		name      string
		plan      []runReply
		owner     *Owner
		uid, gid  int
		readErr   error
		wantCalls [][]string
		wantErr   string
	}{
		{name: "made for uid 1000: made again", plan: []runReply{exists}, owner: &Owner{UID: 998, GID: 998}, uid: 1000, gid: 1000,
			wantCalls: [][]string{add, {"link", "delete", "fctap-1"}, add, {"addr", "add", "172.16.0.1/30", "dev", "fctap-1"}, {"link", "set", "fctap-1", "up"}}},
		{name: "made for no user: made again", plan: []runReply{exists}, owner: &Owner{UID: 998, GID: 998}, uid: -1, gid: -1,
			wantCalls: [][]string{add, {"link", "delete", "fctap-1"}, add, {"addr", "add", "172.16.0.1/30", "dev", "fctap-1"}, {"link", "set", "fctap-1", "up"}}},
		{name: "another group only: made again", plan: []runReply{exists}, owner: &Owner{UID: 998, GID: 998}, uid: 998, gid: 1000,
			wantCalls: [][]string{add, {"link", "delete", "fctap-1"}, add, {"addr", "add", "172.16.0.1/30", "dev", "fctap-1"}, {"link", "set", "fctap-1", "up"}}},
		{name: "made for the jailer's user: kept", plan: []runReply{exists}, owner: &Owner{UID: 998, GID: 998}, uid: 998, gid: 998,
			wantCalls: [][]string{add, {"addr", "add", "172.16.0.1/30", "dev", "fctap-1"}, {"link", "set", "fctap-1", "up"}}},
		{name: "owner unreadable: kept", plan: []runReply{exists}, owner: &Owner{UID: 998, GID: 998}, readErr: errors.New("no such file"),
			wantCalls: [][]string{add, {"addr", "add", "172.16.0.1/30", "dev", "fctap-1"}, {"link", "set", "fctap-1", "up"}}},
		{name: "no jailer: kept", plan: []runReply{exists}, uid: 1000, gid: 1000,
			wantCalls: [][]string{{"tuntap", "add", "fctap-1", "mode", "tap"}, {"addr", "add", "172.16.0.1/30", "dev", "fctap-1"}, {"link", "set", "fctap-1", "up"}}},
		{name: "delete fails", plan: []runReply{exists, {out: []byte("RTNETLINK answers: Operation not permitted"), err: errors.New("exit 2")}},
			owner: &Owner{UID: 998, GID: 998}, uid: 1000, gid: 1000, wantErr: "fctap-1 was made for 1000:1000, not the jailer's 998:998"},
		{name: "second add fails", plan: []runReply{exists, {}, {out: []byte("ioctl(TUNSETIFF): Operation not permitted"), err: errors.New("exit 1")}},
			owner: &Owner{UID: 998, GID: 998}, uid: 1000, gid: 1000, wantErr: "tuntap add fctap-1 again for 998:998"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &recordingRun{plan: tc.plan}
			h := newHostWithRun(r)
			h.Owner = tc.owner
			reads := 0
			h.tapOwner = func(name string) (int, int, error) {
				reads++
				if name != "fctap-1" {
					t.Fatalf("read the owner of %s", name)
				}
				return tc.uid, tc.gid, tc.readErr
			}
			err := h.Ensure(context.Background(), slot)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Ensure = %v, want an error saying %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Ensure: %v", err)
			}
			if len(r.calls) != len(tc.wantCalls) {
				t.Fatalf("ip calls %+v, want %v", r.calls, tc.wantCalls)
			}
			for i, w := range tc.wantCalls {
				if !equalStrings(r.calls[i].args, w) {
					t.Errorf("call %d = %v, want %v", i, r.calls[i].args, w)
				}
			}
			if tc.owner == nil && reads != 0 {
				t.Error("read a TAP's owner with no jailer")
			}
		})
	}
	// A TAP made fresh: no owner read at all.
	r := &recordingRun{}
	h := newHostWithRun(r)
	h.Owner = &Owner{UID: 998, GID: 998}
	h.tapOwner = func(string) (int, int, error) { t.Fatal("read the owner of a TAP it just made"); return 0, 0, nil }
	if err := h.Ensure(context.Background(), slot); err != nil {
		t.Fatal(err)
	}
}

// readTapOwner reads the kernel's owner and group files for a TAP; -1 is
// a TAP made for no user.
func TestReadTapOwner(t *testing.T) {
	dir := t.TempDir()
	old := sysClassNet
	sysClassNet = dir
	t.Cleanup(func() { sysClassNet = old })
	write := func(tap, attr, v string) {
		if err := os.MkdirAll(filepath.Join(dir, tap), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, tap, attr), []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("fctap-1", "owner", "1000\n")
	write("fctap-1", "group", "1000\n")
	write("fctap-2", "owner", "-1\n")
	write("fctap-2", "group", "-1\n")
	write("fctap-3", "owner", "998\n")
	write("fctap-4", "owner", "not a number\n")
	for _, tc := range []struct {
		tap      string
		uid, gid int
		err      bool
	}{{"fctap-1", 1000, 1000, false}, {"fctap-2", -1, -1, false}, {"fctap-3", 0, 0, true}, {"fctap-4", 0, 0, true}, {"fctap-9", 0, 0, true}} {
		uid, gid, err := readTapOwner(tc.tap)
		if (err != nil) != tc.err || (!tc.err && (uid != tc.uid || gid != tc.gid)) {
			t.Errorf("%s: %d:%d, %v", tc.tap, uid, gid, err)
		}
	}
	// Ensure reads it there by default: fctap-1, left for 1000:1000, is
	// made again for the jailer's 998:998.
	r := &recordingRun{plan: []runReply{{out: []byte("File exists"), err: errors.New("exit 2")}}}
	h := newHostWithRun(r)
	h.Owner = &Owner{UID: 998, GID: 998}
	if err := h.Ensure(context.Background(), Slot{TapName: "fctap-1", CIDR: "172.16.0.0/30", HostIP: "172.16.0.1"}); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) < 3 || !equalStrings(r.calls[1].args, []string{"link", "delete", "fctap-1"}) {
		t.Fatalf("ip calls %+v, want the TAP deleted and made again", r.calls)
	}
}
