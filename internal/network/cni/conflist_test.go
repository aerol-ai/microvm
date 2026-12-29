package cni

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestRenderBridgeConflistDefaultsAndNAT(t *testing.T) {
	body, err := RenderBridgeConflist(ConflistOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var top struct {
		CNIVersion string `json:"cniVersion"`
		Name       string `json:"name"`
		Plugins    []struct {
			Type   string `json:"type"`
			Bridge string `json:"bridge"`
			IPMasq bool   `json:"ipMasq"`
			MTU    int    `json:"mtu"`
			IPAM   struct {
				Type   string `json:"type"`
				Subnet string `json:"subnet"`
			} `json:"ipam"`
		} `json:"plugins"`
	}
	if err := json.Unmarshal(body, &top); err != nil {
		t.Fatalf("rendered conflist is not valid JSON: %v", err)
	}
	if top.Name != "aerolvm" || len(top.Plugins) != 1 {
		t.Fatalf("unexpected conflist: %s", body)
	}
	p := top.Plugins[0]
	if p.Type != "bridge" || p.Bridge != "aerolvm0" {
		t.Fatalf("bridge plugin defaults wrong: %+v", p)
	}
	if !p.IPMasq {
		t.Fatal("ipMasq must be true (outbound NAT parity with dockerd)")
	}
	if p.MTU != DefaultBridgeMTU {
		t.Fatalf("MTU = %d, want default %d", p.MTU, DefaultBridgeMTU)
	}
	if p.IPAM.Type != "host-local" || p.IPAM.Subnet == "" {
		t.Fatalf("ipam wrong: %+v", p.IPAM)
	}
}

func TestRenderBridgeConflistHonorsMTU(t *testing.T) {
	body, err := RenderBridgeConflist(ConflistOptions{MTU: 9001, Subnet: "10.99.0.0/16", Bridge: "br9"})
	if err != nil {
		t.Fatal(err)
	}
	s := string(body)
	for _, want := range []string{`"mtu": 9001`, `"10.99.0.0/16"`, `"br9"`} {
		if !contains(s, want) {
			t.Fatalf("rendered conflist missing %q: %s", want, s)
		}
	}
}

func TestRenderBridgeConflistIncludesGateway(t *testing.T) {
	body, err := RenderBridgeConflist(ConflistOptions{Gateway: "10.88.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if !contains(string(body), `"gateway": "10.88.0.1"`) {
		t.Fatalf("gateway not rendered: %s", body)
	}
}

func TestEnsureBridgeConflistWritesThenNoClobber(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "net.d", "aerolvm.conflist")
	if err := EnsureBridgeConflist(path, ConflistOptions{}); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("conflist not written: %v", err)
	}
	// Second call with different opts must NOT clobber an existing file.
	if err := EnsureBridgeConflist(path, ConflistOptions{Bridge: "different0"}); err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatal("EnsureBridgeConflist clobbered an existing conflist")
	}
}

func TestEnsureBridgeConflistRequiresPath(t *testing.T) {
	if err := EnsureBridgeConflist("", ConflistOptions{}); err == nil {
		t.Fatal("want error for empty path")
	}
}

func TestEnsureBridgeConflistMkdirFailure(t *testing.T) {
	dir := t.TempDir()
	blockedParent := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(blockedParent, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(blockedParent, "aerolvm.conflist")
	if err := EnsureBridgeConflist(path, ConflistOptions{}); err == nil {
		t.Fatal("want mkdir failure for non-directory parent")
	}
}

func TestEnsureBridgeConflistWriteFailure(t *testing.T) {
	// A link to itself: the stat fails, so the conflist is not "already
	// there", and the write then fails with ELOOP for every user. A 0555
	// folder would not do: root writes into it anyway (#2383).
	path := filepath.Join(t.TempDir(), "aerolvm.conflist")
	if err := os.Symlink(path, path); err != nil {
		t.Fatal(err)
	}
	err := EnsureBridgeConflist(path, ConflistOptions{})
	if err == nil || !contains(err.Error(), "write cni conflist") {
		t.Fatalf("EnsureBridgeConflist = %v, want a write failure", err)
	}
}

func TestUplinkMTUDoesNotPanic(t *testing.T) {
	// On darwin it returns 0 (stub); on linux it reads /proc/net/route. Either
	// way it must be non-negative and not panic.
	if got := UplinkMTU(); got < 0 {
		t.Fatalf("UplinkMTU = %d, want >= 0", got)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
