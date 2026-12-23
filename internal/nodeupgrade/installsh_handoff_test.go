package nodeupgrade

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/releasesig"
)

// install.sh's re-run hands the files to the installed sandboxd
// (prepare_upgrader_handoff): a --from folder with checksums.txt and its
// signature beside the files, a few files of install.sh's own, and
// --skip-host-apply. With each file named as the release names it, that
// passes the check. The short names install.sh used to send (sandboxd=...)
// are not in the signed checksums.txt, so they are refused; pkg/caddy's
// TestInstallHandsBinariesToTheUpgrader keeps install.sh on asset names and
// on handing over the signature.
func TestInstallShHandOffPassesTheSignatureCheck(t *testing.T) {
	priv := testKey(t)
	next := newRelease("v0.6.12").withMeta(nil)
	handOff := func(r *rig) Request {
		req := r.signedFrom(next, priv)
		for _, own := range []string{"handoff.sha256", "selected-checksums.txt", "checksum-release.json.txt"} {
			writeFile(t, filepath.Join(req.From, own), []byte("install.sh's own\n"))
		}
		req.SkipHostApply = true
		return req
	}
	t.Run("asset names", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		if _, err := r.u.Run(context.Background(), handOff(r)); err != nil {
			t.Fatalf("install.sh's hand-off of a signed release: %v\n%s", err, r.out)
		}
		r.assertInstalled(next, next.caddy)
	})
	t.Run("short names", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		req := handOff(r)
		for asset, short := range map[string]string{"sandboxd_linux_amd64": "sandboxd", "toolboxd_linux_amd64": "toolboxd", "caddy_linux_amd64": "caddy"} {
			if err := os.Rename(filepath.Join(req.From, asset), filepath.Join(req.From, short)); err != nil {
				t.Fatal(err)
			}
			req.SHA256[short] = req.SHA256[asset]
			delete(req.SHA256, asset)
		}
		if _, err := r.u.Run(context.Background(), req); !errors.Is(err, ErrUnsigned) || !strings.Contains(err.Error(), "has no ") {
			t.Fatalf("short names: err = %v, want the signed checksums.txt naming no such file", err)
		}
	})
	t.Run("no signature", func(t *testing.T) {
		// A release from before signed checksums: install.sh hands over
		// what it has, the release URL has no signature either, and this
		// sandboxd refuses, changing nothing.
		r := newRig(t, newRelease("v0.6.11"))
		req := handOff(r)
		if err := os.Remove(filepath.Join(req.From, releasesig.ChecksumsSigName)); err != nil {
			t.Fatal(err)
		}
		if _, err := r.u.Run(context.Background(), req); !errors.Is(err, ErrUnsigned) || !strings.Contains(err.Error(), "nothing was changed") {
			t.Fatalf("no signature: err = %v", err)
		}
	})
}
