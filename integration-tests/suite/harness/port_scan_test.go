package harness

import (
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// #2497: the ports a scan of the addresses that route nowhere finds open
// are the network's, on any of those addresses, sorted and once each.
func TestNetworkAnswered(t *testing.T) {
	for _, tc := range []struct {
		name      string
		answers   map[string][]int // what each nowhere address answers on
		exhausted map[string]bool
		ports     []int
		want      []int
		wantEx    bool
	}{
		{name: "a network that answers nowhere", ports: []int{21, 22, 443}},
		{name: "a carrier that answers 21 everywhere", answers: map[string][]int{"192.0.2.1": {21}, "198.51.100.1": {21}}, ports: []int{21, 22, 443}, want: []int{21}},
		{name: "only one of the addresses answers", answers: map[string][]int{"198.51.100.1": {8080, 21}}, ports: []int{21, 8080}, want: []int{21, 8080}},
		{name: "a scanner short of file descriptors", exhausted: map[string]bool{"192.0.2.1": true}, ports: []int{21}, wantEx: true},
		{name: "no ports: no dial", ports: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dialed []string
			scan := func(host string, ports []int) ([]int, bool) {
				dialed = append(dialed, host)
				if !reflect.DeepEqual(ports, tc.ports) {
					t.Errorf("scan of %s got ports %v, want %v", host, ports, tc.ports)
				}
				return tc.answers[host], tc.exhausted[host]
			}
			got, ex := NetworkAnswered(tc.ports, scan)
			if !reflect.DeepEqual(got, tc.want) || ex != tc.wantEx {
				t.Fatalf("NetworkAnswered = %v, %v; want %v, %v", got, ex, tc.want, tc.wantEx)
			}
			if len(tc.ports) == 0 {
				if len(dialed) != 0 {
					t.Fatalf("dialed %v with no ports", dialed)
				}
				return
			}
			if !reflect.DeepEqual(dialed, NowhereAddrs) {
				t.Fatalf("dialed %v, want every one of %v", dialed, NowhereAddrs)
			}
		})
	}
}

// The addresses must be ones no host may answer on: documentation ranges.
func TestNowhereAddrsAreDocumentationRanges(t *testing.T) {
	for _, a := range NowhereAddrs {
		if !strings.HasPrefix(a, "192.0.2.") && !strings.HasPrefix(a, "198.51.100.") && !strings.HasPrefix(a, "203.0.113.") {
			t.Errorf("%s is not in an RFC 5737 documentation range", a)
		}
	}
	if len(NowhereAddrs) < 2 {
		t.Errorf("one address only: %v", NowhereAddrs)
	}
}

// A node's open ports: allowed ones pass, a port the network answers
// everywhere is unproven (not a finding), and any other is a finding.
func TestJudgePortScan(t *testing.T) {
	allowed := func(p int) bool { return p == 22 || p == 443 || (p >= 22000 && p <= 23000) }
	for _, tc := range []struct {
		name            string
		open, byNetwork []int
		want            PortScanVerdict
	}{
		{name: "only allowed ports", open: []int{22, 443, 22001}},
		{name: "a port the node opened", open: []int{22, 443, 9100}, want: PortScanVerdict{Unexpected: []int{9100}}},
		{name: "the carrier's 21 is unproven, not a finding", open: []int{21, 22, 443}, byNetwork: []int{21}, want: PortScanVerdict{Unproven: []int{21}}},
		{name: "a finding beside an unproven port stays a finding", open: []int{21, 443, 9100}, byNetwork: []int{21}, want: PortScanVerdict{Unexpected: []int{9100}, Unproven: []int{21}}},
		{name: "an allowed port the network answers is still allowed", open: []int{443}, byNetwork: []int{443}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := JudgePortScan(tc.open, allowed, tc.byNetwork); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("JudgePortScan(%v, network %v) = %+v, want %+v", tc.open, tc.byNetwork, got, tc.want)
			}
		})
	}
}

// Inconclusive skips the test, with a marker gen reads and the same reason
// in the skip, on one line. (A test that failed first stays a fail: go test
// keeps it failed, and gen's TestClassifyInconclusiveMarker covers the row.)
func TestInconclusive(t *testing.T) {
	var log []string
	rec := &recordTB{TB: t, log: &log}
	done := make(chan struct{})
	go func() {
		defer close(done)
		Inconclusive(rec, "network answers %v\non 2 lines", []int{21})
	}()
	<-done
	if !rec.skipped {
		t.Fatal("Inconclusive did not skip")
	}
	if len(log) != 1 {
		t.Fatalf("logged %q, want one marker line", log)
	}
	why, ok := ParseInconclusiveMarker("    bank_security_test.go:1185: " + log[0] + "\n")
	if !ok || why != "network answers [21] on 2 lines" {
		t.Fatalf("marker %q parses to %q, %v", log[0], why, ok)
	}
	if rec.skip != "inconclusive: network answers [21] on 2 lines" {
		t.Errorf("skip message %q", rec.skip)
	}
	if _, ok := ParseInconclusiveMarker("ucinconclusive=   "); ok {
		t.Error("an empty reason parsed as a marker")
	}
	if _, ok := ParseInconclusiveMarker("    x.go:1: ucdetail=12ms"); ok {
		t.Error("a detail marker parsed as an inconclusive one")
	}
}

// recordTB records Log and Skip; Skip ends the goroutine as testing's does.
type recordTB struct {
	testing.TB
	log     *[]string
	skip    string
	skipped bool
}

func (r *recordTB) Helper()         {}
func (r *recordTB) Log(args ...any) { *r.log = append(*r.log, fmt.Sprint(args...)) }
func (r *recordTB) Skip(args ...any) {
	r.skip, r.skipped = fmt.Sprint(args...), true
	runtime.Goexit()
}
