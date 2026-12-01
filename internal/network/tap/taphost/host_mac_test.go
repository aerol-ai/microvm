package taphost

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A restore's slot carries the MAC its TAP had at the stop: it goes on the
// TAP in the same `ip link set ... up` call, so no exec is added, and a
// slot without one keeps the command every create runs today.
func TestEnsure_SetsHostMAC(t *testing.T) {
	cases := []struct {
		name, mac string
		want      []string
	}{
		{"none: as every create", "", []string{"link", "set", "fctap-7", "up"}},
		{"restore", "06:F5:84:57:DE:5D", []string{"link", "set", "fctap-7", "address", "06:f5:84:57:de:5d", "up"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := &recordingRun{}
			h := newHostWithRun(r)
			slot := Slot{TapName: "fctap-7", CIDR: "172.16.0.28/30", HostIP: "172.16.0.29", GuestIP: "172.16.0.30", VsockCID: 10, HostMAC: tc.mac}
			if err := h.Ensure(context.Background(), slot); err != nil {
				t.Fatal(err)
			}
			if len(r.calls) != 4 {
				t.Fatalf("%d ip calls, want 4: %+v", len(r.calls), r.calls)
			}
			if !equalStrings(r.calls[2].args, tc.want) {
				t.Errorf("link call %v, want %v", r.calls[2].args, tc.want)
			}
		})
	}
}

// A MAC no TAP takes is refused before the link comes up; a failed link
// call names the whole command.
func TestEnsure_HostMACErrors(t *testing.T) {
	r := &recordingRun{}
	h := newHostWithRun(r)
	slot := Slot{TapName: "fctap-8", CIDR: "172.16.0.32/30", HostIP: "172.16.0.33", HostMAC: "01:00:5e:00:00:01"}
	err := h.Ensure(context.Background(), slot)
	if err == nil || !strings.Contains(err.Error(), "not a locally administered unicast MAC") {
		t.Fatalf("multicast host MAC: %v", err)
	}
	for _, c := range r.calls {
		if c.args[0] == "link" {
			t.Fatalf("the link was set with a refused MAC: %+v", r.calls)
		}
	}

	r = &recordingRun{plan: []runReply{{}, {}, {out: []byte("RTNETLINK answers: Device or resource busy"), err: errors.New("exit 2")}}}
	h = newHostWithRun(r)
	slot.HostMAC = "02:aa:bb:cc:dd:01"
	err = h.Ensure(context.Background(), slot)
	if err == nil || !strings.Contains(err.Error(), "link set fctap-8 address 02:aa:bb:cc:dd:01 up") {
		t.Fatalf("link failure: %v", err)
	}
}

func TestValidHostMAC(t *testing.T) {
	cases := []struct {
		in, want string
		ok       bool
	}{
		{"02:aa:bb:cc:dd:01", "02:aa:bb:cc:dd:01", true},
		{" 06:F5:84:57:DE:5D\n", "06:f5:84:57:de:5d", true}, // sysfs, with its newline
		{"02-aa-bb-cc-dd-01", "02:aa:bb:cc:dd:01", true},
		{"00:16:3e:00:00:01", "", false}, // universally administered
		{"03:aa:bb:cc:dd:01", "", false}, // multicast
		{"00:00:00:00:00:00", "", false},
		{"ff:ff:ff:ff:ff:ff", "", false},       // broadcast       // zero
		{"02:00:5e:10:00:00:00:01", "", false}, // eight bytes
		{"not a mac", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		got, ok := ValidHostMAC(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("ValidHostMAC(%q) = %q, %v; want %q, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestReadMAC(t *testing.T) {
	dir := t.TempDir()
	old := sysClassNet
	sysClassNet = dir
	t.Cleanup(func() { sysClassNet = old })
	for tap, mac := range map[string]string{"fctap-1": "06:f5:84:57:de:5d\n", "fctap-2": "00:16:3e:00:00:01\n"} {
		if err := os.MkdirAll(filepath.Join(dir, tap), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, tap, "address"), []byte(mac), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := ReadMAC("fctap-1"); err != nil || got != "06:f5:84:57:de:5d" {
		t.Errorf("fctap-1: %q, %v", got, err)
	}
	for _, name := range []string{"fctap-2", "fctap-9", "", "..", "../fctap-1", "a\x00b"} {
		if got, err := ReadMAC(name); err == nil {
			t.Errorf("ReadMAC(%q) = %q, want an error", name, got)
		}
	}
}
