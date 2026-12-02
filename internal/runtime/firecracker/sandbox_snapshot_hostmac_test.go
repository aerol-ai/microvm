package firecracker

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/aerol-ai/microvm/pkg/models"
)

func withTapMAC(t *testing.T, mac string, err error) *[]string {
	t.Helper()
	var asked []string
	old := readTapMAC
	readTapMAC = func(tap string) (string, error) {
		asked = append(asked, tap)
		return mac, err
	}
	t.Cleanup(func() { readTapMAC = old })
	return &asked
}

// The stop records the MAC its TAP has, and the start makes the TAP again
// with it: the restored guest's ARP cache names that MAC as its gateway's
// (M2 (a), run m2a-pod-1201b). A create makes its TAP as before, with no
// MAC of its own.
func TestStopStartKeepsTheTapMAC(t *testing.T) {
	f := newDriverFixture(t)
	ctx := context.Background()
	asked := withTapMAC(t, "06:f5:84:57:de:5d", nil)

	if _, err := f.driver.Create(ctx, models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 128, DiskGB: 1}, "sb-mac", "tok", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if f.tapHost.lastSlot.HostMAC != "" {
		t.Fatalf("create made its TAP with host MAC %q, want the kernel's", f.tapHost.lastSlot.HostMAC)
	}
	if err := f.driver.Stop(ctx, "sb-mac"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if len(*asked) != 1 || (*asked)[0] != "fctap-test" {
		t.Fatalf("stop read the MAC of %v, want [fctap-test]", *asked)
	}
	manifest, err := f.driver.readSandboxSnapshotManifest("sb-mac")
	if err != nil {
		t.Fatal(err)
	}
	if manifest.HostMAC != "06:f5:84:57:de:5d" {
		t.Fatalf("manifest host MAC %q", manifest.HostMAC)
	}
	if _, err := f.driver.StartWithIdentity(ctx, "sb-mac", "sb-mac", "tok"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	got := f.tapHost.lastSlot
	if got.TapName != "fctap-test" || got.HostMAC != "06:f5:84:57:de:5d" || got.GuestMAC != macFromCID(3) {
		t.Fatalf("start made the TAP with %+v, want fctap-test, host MAC 06:f5:84:57:de:5d, guest MAC of CID 3", got)
	}
}

// A stop that cannot read the MAC still stops, and records none; a start
// whose manifest has none, or one no TAP takes, leaves the MAC to the
// kernel, as before.
func TestStopStartWithoutAUsableTapMAC(t *testing.T) {
	cases := []struct {
		name     string
		readMAC  string
		readErr  error
		manifest string // "" keeps what the stop wrote
	}{
		{name: "stop cannot read it", readErr: errors.New("no such file")},
		{name: "manifest from before the field", readMAC: "06:f5:84:57:de:5d", manifest: "-"},
		{name: "manifest MAC no TAP takes", readMAC: "06:f5:84:57:de:5d", manifest: "01:00:5e:00:00:01"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newDriverFixture(t)
			ctx := context.Background()
			withTapMAC(t, tc.readMAC, tc.readErr)
			if _, err := f.driver.Create(ctx, models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 128, DiskGB: 1}, "sb-nomac", "tok", nil); err != nil {
				t.Fatalf("Create: %v", err)
			}
			if err := f.driver.Stop(ctx, "sb-nomac"); err != nil {
				t.Fatalf("Stop: %v", err)
			}
			if tc.manifest != "" {
				_, _, _, _, _, path := f.driver.sandboxSnapshotPaths("sb-nomac")
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				var m map[string]any
				if err := json.Unmarshal(raw, &m); err != nil {
					t.Fatal(err)
				}
				if tc.manifest == "-" {
					delete(m, "host_mac")
				} else {
					m["host_mac"] = tc.manifest
				}
				raw, _ = json.Marshal(m)
				if err := os.WriteFile(path, raw, 0o600); err != nil {
					t.Fatal(err)
				}
			} else if m, _ := f.driver.readSandboxSnapshotManifest("sb-nomac"); m == nil || m.HostMAC != "" {
				t.Fatalf("manifest %+v, want no host MAC", m)
			}
			if _, err := f.driver.StartWithIdentity(ctx, "sb-nomac", "sb-nomac", "tok"); err != nil {
				t.Fatalf("Start: %v", err)
			}
			if got := f.tapHost.lastSlot.HostMAC; got != "" {
				t.Fatalf("start made the TAP with host MAC %q, want the kernel's", got)
			}
		})
	}
}
