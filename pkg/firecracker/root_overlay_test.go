package firecracker

import "testing"

func TestSplitRootOverlayChecksum(t *testing.T) {
	const base = "sha256:aa|sha256:bb"
	for _, tc := range []struct {
		name, in, base, digest string
		ok                     bool
	}{
		{"three parts", base + "|sha256-blocks:cc", base, "cc", true},
		{"two parts (an older or read-only snapshot)", base, base, "", false},
		{"empty", "", "", "", false},
		{"third part with another prefix", base + "|sha256:cc", base + "|sha256:cc", "", false},
		{"empty digest", base + "|sha256-blocks:", base + "|sha256-blocks:", "", false},
		{"digest alone", "sha256-blocks:cc", "sha256-blocks:cc", "", false},
		{"one part before the digest", "sha256:aa|sha256-blocks:cc", "sha256:aa|sha256-blocks:cc", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotBase, gotDigest, ok := SplitRootOverlayChecksum(tc.in)
			if gotBase != tc.base || gotDigest != tc.digest || ok != tc.ok {
				t.Fatalf("SplitRootOverlayChecksum(%q) = %q, %q, %v; want %q, %q, %v",
					tc.in, gotBase, gotDigest, ok, tc.base, tc.digest, tc.ok)
			}
			if HasRootOverlay(tc.in) != tc.ok {
				t.Fatalf("HasRootOverlay(%q) = %v, want %v", tc.in, !tc.ok, tc.ok)
			}
		})
	}
}

func TestJoinRootOverlayChecksumRoundTrips(t *testing.T) {
	const base = "sha256:aa|sha256:bb"
	joined := JoinRootOverlayChecksum(base, "cc")
	if joined != "sha256:aa|sha256:bb|sha256-blocks:cc" {
		t.Fatalf("JoinRootOverlayChecksum = %q", joined)
	}
	gotBase, digest, ok := SplitRootOverlayChecksum(joined)
	if !ok || gotBase != base || digest != "cc" {
		t.Fatalf("split(join) = %q, %q, %v", gotBase, digest, ok)
	}
}

func TestSnapshotOverlayPath(t *testing.T) {
	for in, want := range map[string]string{
		"/t/py/snapshot.memory":        "/t/py/snapshot.overlay",
		"/t/py/snapshot.m1x2y3.memory": "/t/py/snapshot.m1x2y3.overlay",
		"/t/py/odd-name":               "/t/py/odd-name.overlay",
		"":                             "",
	} {
		if got := SnapshotOverlayPath(in); got != want {
			t.Errorf("SnapshotOverlayPath(%q) = %q, want %q", in, got, want)
		}
	}
}
