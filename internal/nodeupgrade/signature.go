package nodeupgrade

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/releasesig"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// The release signature (plans/managed-sandbox-plane.md Phase 0 G9). Every
// file an upgrade installs is checked against the SHA-256 its request
// gives, and the request comes from whoever called the node: an operator
// at a shell, the rollout leader, the single-node API, in a managed fleet a
// control plane. So before any of those hashes is trusted, the node checks
// that the release key signed the checksums.txt they come from, and that
// each hash is the one that file gives, under the file's own name and
// under its copy named for the requested version (release.yml ships both),
// so another release's signed checksums.txt does not pass for this one.
// The key is the one the root helper's check trusts (releaseKeys, the
// rootswap file releasesig reads too), built into this binary, so nothing
// the caller sends can add a key.
//
// The check runs before anything is staged, so no file of an unsigned
// release is ever written to the node, let alone run (checkStagedVersion
// runs the staged sandboxd). Three cases need no release signature:
//   - a rollback that puts back only this node's own *.prev files: the
//     files the last upgrade replaced, which this node ran before;
//   - --allow-unsigned, which only a person at the node's shell can give
//     (Request.AllowUnsigned): dev and test builds have no signature;
//   - SB_UPGRADE_ALLOW_UNSIGNED=true in the node's env files
//     (Paths.AllowUnsigned), for a dev or test fleet that upgrades its own
//     builds over the API. Only who can write /etc/sandboxd sets it; no
//     API request can.

// signedChecksumsNames are checksums.txt and its signature: the two files a
// request may name besides the ones it installs.
var signedChecksumsNames = []string{releasesig.ChecksumsName, releasesig.ChecksumsSigName}

func isSignedChecksumsFile(name string) bool { return upgradewire.IsSignedChecksumsFile(name) }

// ErrUnsigned is a request whose files the release signature does not
// cover: no signature, a bad one, or a hash it does not give.
var ErrUnsigned = errors.New("not signed by an AerolVM release")

// checkReleaseSignature checks the files the request names (specs) against
// the release's signed checksums.txt. st.Files says which files change,
// for a rollback's own-files case.
func (u *Upgrader) checkReleaseSignature(ctx context.Context, st *State, req Request, specs []fileSpec) error {
	if len(specs) == 0 {
		// The *.prev rollback: no file comes from the request.
		return nil
	}
	if req.AllowUnsigned {
		u.logf("WARNING: --allow-unsigned: the files are not checked against a release signature")
		return nil
	}
	if u.Paths.AllowUnsigned {
		u.logf("WARNING: SB_UPGRADE_ALLOW_UNSIGNED=true on this node: the files are not checked against a release signature")
		return nil
	}
	if req.Rollback && ownPrevFiles(st) {
		u.logf("rollback to this node's own previous files: no release signature needed")
		return nil
	}
	checksums, sig, err := u.signedChecksumsFiles(ctx, req)
	if err != nil {
		return fmt.Errorf("%w: %v; nothing was changed", ErrUnsigned, err)
	}
	keys, err := releaseKeys()
	if err != nil {
		return fmt.Errorf("%w: release keys: %v; nothing was changed", ErrUnsigned, err)
	}
	signed, err := releasesig.VerifyChecksums(keys, checksums, sig)
	if err != nil {
		return fmt.Errorf("%w: %v; nothing was changed", ErrUnsigned, err)
	}
	for _, s := range specs {
		if err := checkSigned(signed, s, req.Version); err != nil {
			return fmt.Errorf("%w: %v; nothing was changed", ErrUnsigned, err)
		}
	}
	u.logf("release signature checked: %s's checksums.txt gives every file's SHA-256", req.Version)
	return nil
}

// checkSigned checks one file's hash against the signed checksums, under
// its name and under version's tagged copy of it.
func checkSigned(signed map[string]string, s fileSpec, version string) error {
	tagged := s.asset
	if !strings.HasPrefix(tagged, version+"_") {
		tagged = version + "_" + s.asset
	}
	for _, name := range []string{s.asset, tagged} {
		want, ok := signed[name]
		if !ok {
			return fmt.Errorf("the signed %s has no %s, so it is not %s's", releasesig.ChecksumsName, name, version)
		}
		if want != s.sha256 {
			return fmt.Errorf("%s: SHA-256 %s is not the %s the signed %s gives", s.asset, s.sha256, want, releasesig.ChecksumsName)
		}
	}
	return nil
}

// ownPrevFiles says the rollback installs nothing but this node's own
// *.prev files: each file it changes is a plain installed file whose
// *.prev, which the upgrader made, holds exactly the requested bytes. A
// file with no installed path (release.json) is not one of them.
func ownPrevFiles(st *State) bool {
	for _, f := range st.Files {
		if f.Path == "" || f.notPlain {
			return false
		}
		if !f.Changed {
			continue
		}
		if prev, err := prevSHA256(f.Path + ".prev"); err != nil || prev != f.SHA256 {
			return false
		}
	}
	return true
}

// signedChecksumsFiles reads checksums.txt and its signature from where the
// request's other files come from: --from, or the release URL. A hash the
// request gives for either is checked too, as for any file; the signature
// is what makes them trusted.
func (u *Upgrader) signedChecksumsFiles(ctx context.Context, req Request) (checksums, sig []byte, err error) {
	out := make([][]byte, len(signedChecksumsNames))
	for i, name := range signedChecksumsNames {
		limit := int64(releasesig.MaxChecksumsSize)
		if name == releasesig.ChecksumsSigName {
			limit = releasesig.MaxSigSize
		}
		raw, from, err := u.readReleaseFile(ctx, req, name, limit)
		if err != nil {
			return nil, nil, err
		}
		if want := strings.ToLower(strings.TrimSpace(req.SHA256[name])); want != "" {
			sum := sha256.Sum256(raw)
			if got := hex.EncodeToString(sum[:]); got != want {
				return nil, nil, fmt.Errorf("%s from %s has sha256 %s, want %s", name, from, got, want)
			}
		}
		out[i] = raw
	}
	return out[0], out[1], nil
}

// releaseFileFallbackTimeout bounds reading a signed-checksums file from the
// release URL when --from lacks it: a node with no way out answers within
// it, rather than after the OS gives up connecting.
var releaseFileFallbackTimeout = 30 * time.Second

// readReleaseFile reads one small release file, at most limit bytes: from
// --from, or the release URL. A --from folder that lacks it (an aerolvm
// from before signed checksums sent the files, or an older leader did) gets
// it from the release URL: only the release key can have signed what comes
// back, so where it came from adds no trust.
func (u *Upgrader) readReleaseFile(ctx context.Context, req Request, name string, limit int64) ([]byte, string, error) {
	var (
		r    io.ReadCloser
		from string
		err  error
	)
	if req.From != "" {
		from = filepath.Join(req.From, name)
		r, err = os.Open(from)
		if errors.Is(err, fs.ErrNotExist) {
			missing := from
			err = errors.New("no release URL is set")
			if u.Paths.ReleaseURL != "" {
				fctx, cancel := context.WithTimeout(ctx, releaseFileFallbackTimeout)
				defer cancel()
				from = u.releaseFileURL(req.Version, name)
				r, _, err = u.Host.Fetch(fctx, from)
			}
			if err != nil {
				// The fix for an old aerolvm is a newer one, not a switch
				// that turns the check off.
				return nil, missing, fmt.Errorf("%s is not in %s, nor at the release URL (%v): a release from before signed checksums, "+
					"an aerolvm from before them that sent the files (use a newer aerolvm; a rollout one started keeps its files when applied again, so roll it back, then apply again), "+
					"or a build that is not a release "+
					"(for a dev or test build: sudo sandboxd upgrade node --allow-unsigned on the node, or SB_UPGRADE_ALLOW_UNSIGNED=true in its env file)",
					name, req.From, err)
			}
			u.logf("%s is not in %s; read it from %s", name, req.From, from)
		}
	} else {
		from = u.releaseFileURL(req.Version, name)
		r, _, err = u.Host.Fetch(ctx, from)
	}
	if err != nil {
		return nil, from, fmt.Errorf("get %s: %w", name, err)
	}
	defer r.Close()
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, io.LimitReader(r, limit+1)); err != nil {
		return nil, from, fmt.Errorf("read %s from %s: %w", name, from, err)
	}
	if int64(buf.Len()) > limit {
		return nil, from, fmt.Errorf("%s from %s is over %d bytes", name, from, limit)
	}
	return buf.Bytes(), from, nil
}

func (u *Upgrader) releaseFileURL(version, name string) string {
	return u.Paths.ReleaseURL + "/" + url.PathEscape(version) + "/" + url.PathEscape(name)
}
