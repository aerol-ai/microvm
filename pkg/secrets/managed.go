package secrets

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

// A data ring the operator manages (Phase 4a.1, review P2-2).
//
// On Kubernetes, a remote cell's gateways and workers get their wrapped
// data ring from a Secret the operator owns, mounted read-only (the source,
// SB_CREDENTIAL_KEY_WRAPPED_SOURCE, and the one before the last rewrap
// next to it with ".prev"). sandboxd never rewraps that ring with the key
// store: a rewrap is the operator's Job, which runs with the workers' key
// store identity and no Kubernetes write rights. sandboxd takes the
// Secret's file instead, into its own key file (mode 0600), once the file
// opens with this node's key store to the very ring the node holds.
//
//	Secret (kubelet keeps it current) ──(same ring? opens here?)──▶ key file ──▶ the next start

// TerminationMessageLimit is the most a rewrapped ring may weigh to come
// back in a Kubernetes Job's termination message. The kubelet keeps 4096
// bytes of it and cuts the rest; the gap is headroom. Compressing does not
// help: the file is mostly key-store ciphertext, which does not compress,
// and the message is text, so a compressed file would be base64 again.
const TerminationMessageLimit = 3584

// ManagedRingPrev is the source's previous wrapping, next to it.
func ManagedRingPrev(src string) string { return src + ".prev" }

// SameRing reports whether a and b hold the same ring, wrapped the same
// way or not: the same keys (id and check) in the same states. Only the
// wrapped bytes, the provider and the key reference may differ.
func SameRing(a, b WrappedKeyFile) bool {
	ea, eb := sortedEntries(a.Entries()), sortedEntries(b.Entries())
	if len(ea) != len(eb) {
		return false
	}
	for i := range ea {
		if ea[i].ID != eb[i].ID || ea[i].State != eb[i].State || !bytes.Equal(ea[i].Check, eb[i].Check) {
			return false
		}
	}
	return true
}

// WrappingWords names what wraps f, for a person: "awskms alias/x" with
// the key version when the backend says one.
func WrappingWords(f WrappedKeyFile) string {
	words := strings.TrimSpace(f.Provider + " " + f.KeyRef)
	if v := f.KeyVersion(); v != "" {
		words += " " + v
	}
	if words == "" {
		return "an unnamed key"
	}
	return words
}

// OpenManagedRing picks the wrapping this node starts from: the source,
// then the source's previous wrapping, the first that opens with w. It
// writes that file to dst, where sandboxd's boot reads its key, and
// returns it. With no source at all (the Secret is not mounted) dst is
// left as setup copied it. When neither file opens, the error names the
// key each one needs, and sandboxd does not start.
func OpenManagedRing(ctx context.Context, w DataKeyWrapper, src, dst string) (WrappedKeyFile, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, unwrapTimeout)
	defer cancel()
	var tried []string
	for _, path := range []string{src, ManagedRingPrev(src)} {
		raw, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			tried = append(tried, fmt.Sprintf("%s: %v", path, err))
			continue
		}
		f, err := ParseWrappedKeyFile(raw, path)
		if err != nil {
			tried = append(tried, err.Error())
			continue
		}
		if _, err := UnwrapRing(ctx, w, f, nil); err != nil {
			tried = append(tried, fmt.Sprintf("%s, wrapped under %s: %v", path, WrappingWords(f), err))
			continue
		}
		if err := writeIfChanged(dst, f); err != nil {
			return WrappedKeyFile{}, false, err
		}
		return f, true, nil
	}
	if len(tried) == 0 {
		return WrappedKeyFile{}, false, nil
	}
	return WrappedKeyFile{}, false, fmt.Errorf("the data ring opens from neither of the operator's files with this node's key store (%s): give this node's identity decrypt rights on the key named, or put back a wrapping it can open", strings.Join(tried, "; "))
}

// AdoptManagedRing is the watch: when the source no longer matches dst it
// takes the source, once the source holds the same ring as dst and opens
// with w. It reports whether dst changed. A source that holds another ring
// or does not open is an error, and dst is left as it was: the node keeps
// starting from the wrapping it has.
func AdoptManagedRing(ctx context.Context, w DataKeyWrapper, src, dst string) (bool, error) {
	raw, err := os.ReadFile(src)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	have, err := ReadWrappedKeyFile(dst)
	if err != nil {
		return false, err
	}
	f, err := ParseWrappedKeyFile(raw, src)
	if err != nil {
		return false, err
	}
	if bytes.Equal(mustJSON(f), mustJSON(have)) {
		return false, nil
	}
	if !SameRing(have, f) {
		return false, fmt.Errorf("%s holds another ring (fingerprint %s) than this node's (%s): not taken", src, f.Fingerprint(), have.Fingerprint())
	}
	ctx, cancel := context.WithTimeout(ctx, unwrapTimeout)
	defer cancel()
	if _, err := UnwrapRing(ctx, w, f, nil); err != nil {
		return false, fmt.Errorf("%s, wrapped under %s, does not open with this node's key store: not taken: %w", src, WrappingWords(f), err)
	}
	if err := ReplaceWrappedKeyFile(dst, have, f); err != nil {
		return false, err
	}
	return true, nil
}

func mustJSON(f WrappedKeyFile) []byte {
	b, _ := json.Marshal(f)
	return b
}

// writeIfChanged writes f to path unless path holds it already, so a
// restart with an unchanged Secret leaves the key file alone.
func writeIfChanged(path string, f WrappedKeyFile) error {
	if have, err := ReadWrappedKeyFile(path); err == nil && bytes.Equal(mustJSON(have), mustJSON(f)) {
		return nil
	}
	return WriteWrappedKeyFile(path, f)
}

// MarshalForTermination is f as a rewrap Job's answer: the file's JSON,
// refused when it is over TerminationMessageLimit.
func MarshalForTermination(f WrappedKeyFile) ([]byte, error) {
	raw := mustJSON(f)
	if len(raw) > TerminationMessageLimit {
		return nil, fmt.Errorf("the rewrapped ring is %d bytes, over the %d a Job's termination message carries: retire the ring's old keys first (sandboxd key rotate --retire), then rewrap again", len(raw), TerminationMessageLimit)
	}
	return raw, nil
}
