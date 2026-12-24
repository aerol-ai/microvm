package secrets

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/pkg/ringwire"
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
// opens with this node's key store and holds the ring the node holds (the
// same fingerprint).
//
//	Secret (kubelet keeps it current) ──(same ring? opens here?)──▶ key file ──▶ the re-check, the next start

// TerminationMessageLimit is the most a rewrapped ring may weigh to come
// back in a Kubernetes Job's termination message. The kubelet keeps 4096
// bytes of it and cuts the rest; the gap is headroom. Compressing does not
// help: the file is mostly key-store ciphertext, which does not compress,
// and the message is text, so a compressed file would be base64 again.
const TerminationMessageLimit = 3584

// ManagedRingPrev is the source's previous wrapping, next to it.
func ManagedRingPrev(src string) string { return src + ".prev" }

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

// managedOpenRetries are the waits before each new try of the source
// after a key-store error that passes (throttled, unavailable), at a pod
// start. Many pods start at once after a rollout, and one throttled call
// must not stop a start, nor send it to the previous wrapping.
var managedOpenRetries = []time.Duration{200 * time.Millisecond, time.Second, 3 * time.Second}

// OpenManagedRing picks the wrapping this node starts from and writes it
// to dst, where sandboxd's boot reads its key: the source, tried again
// after a key-store error that passes; else the source's previous
// wrapping, only when it holds the same keys (the same key IDs, states and
// checks) as the source. The previous wrapping is "the one before the last
// rewrap", and nothing keeps it at the ring's current state: after a
// rewrap, a key rotation step changes the source alone. Starting from an
// older state would seal with a key that is not the current one, which
// the other nodes may already have retired (#1966 review R3-P2-1). So a
// start never takes an older state: it fails, and Kubernetes starts the
// pod again. With no source at all (the Secret is not mounted) dst is left
// as setup copied it.
func OpenManagedRing(ctx context.Context, w DataKeyWrapper, src, dst string) (WrappedKeyFile, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, unwrapTimeout)
	defer cancel()
	cur, curErr := readManagedFile(src)
	prev, prevErr := readManagedFile(ManagedRingPrev(src))
	switch {
	case errors.Is(curErr, os.ErrNotExist) && errors.Is(prevErr, os.ErrNotExist):
		return WrappedKeyFile{}, false, nil
	case errors.Is(curErr, os.ErrNotExist):
		return WrappedKeyFile{}, false, fmt.Errorf("%s is missing and only %s is there, which may be an older state of the data ring: not started from it; put the operator's file back", src, ManagedRingPrev(src))
	case curErr != nil:
		return WrappedKeyFile{}, false, curErr
	}
	err := unwrapManaged(ctx, w, cur)
	if err == nil {
		return cur, true, writeIfChanged(dst, cur)
	}
	tried := []string{fmt.Sprintf("%s, wrapped under %s: %v", src, WrappingWords(cur), err)}
	switch {
	case errors.Is(prevErr, os.ErrNotExist):
	case prevErr != nil:
		tried = append(tried, prevErr.Error())
	case !sameRingKeys(prev, cur):
		tried = append(tried, fmt.Sprintf("%s holds another state of the ring than %s (keys %s, not %s): not used, since it would seal with a key that is not the current one", ManagedRingPrev(src), src, ringKeysName(prev), ringKeysName(cur)))
	default:
		if _, err := UnwrapRing(ctx, w, prev, nil); err != nil {
			tried = append(tried, fmt.Sprintf("%s, wrapped under %s: %v", ManagedRingPrev(src), WrappingWords(prev), err))
			break
		}
		return prev, true, writeIfChanged(dst, prev)
	}
	return WrappedKeyFile{}, false, fmt.Errorf("the data ring does not open from the operator's files with this node's key store (%s): give this node's identity decrypt rights on the key named, or put back a wrapping it can open", strings.Join(tried, "; "))
}

// unwrapManaged opens f, trying again after each wait in
// managedOpenRetries while the key store's error is one that passes.
func unwrapManaged(ctx context.Context, w DataKeyWrapper, f WrappedKeyFile) error {
	for i := 0; ; i++ {
		_, err := UnwrapRing(ctx, w, f, nil)
		if err == nil || i == len(managedOpenRetries) ||
			!errors.Is(err, ErrProviderThrottled) && !errors.Is(err, ErrProviderUnavailable) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(managedOpenRetries[i]):
		}
	}
}

// readManagedFile reads and parses one of the operator's files.
func readManagedFile(path string) (WrappedKeyFile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return WrappedKeyFile{}, err
	}
	return ParseWrappedKeyFile(raw, path)
}

// ringKeysName names f's key set (every key's ID, state and check), as
// ringwire.KeySetName does; "" when f does not parse as a ring.
func ringKeysName(f WrappedKeyFile) string {
	id, err := ringwire.Parse(mustJSON(f))
	if err != nil {
		return ""
	}
	return id.Shape
}

// followRing says to holds the same or a later state of from's ring, by
// the operator's rule (ringwire.Follow): the same key under each id, the
// current key's id never lower, a retired key never back. A file either
// side that ringwire does not read is refused, never taken as "no keys",
// which Follow would let anything follow.
func followRing(from, to WrappedKeyFile) error {
	a, err := ringwire.Parse(mustJSON(from))
	if err != nil {
		return err
	}
	b, err := ringwire.Parse(mustJSON(to))
	if err != nil {
		return err
	}
	_, _, err = ringwire.Follow(a.Keys, b.Keys)
	return err
}

// sameRingKeys reports whether a and b hold the same keys: one is a
// rewrap of the other, with no rotation step between.
func sameRingKeys(a, b WrappedKeyFile) bool {
	name := ringKeysName(a)
	return name != "" && name == ringKeysName(b)
}

// AdoptManagedRing is the watch: when the source no longer matches dst it
// takes the source, once the source holds the same ring as dst (the same
// fingerprint) at the same or a later state (ringwire.Follow) and opens
// with w. It reports whether dst changed. A rewrap keeps every key; a key
// rotation step (a key staged, promoted or retired) keeps the fingerprint
// too, and the re-check that reads dst next applies it, as on a node
// outside Kubernetes. Taking it live matters: a promote that reached only
// the pods made since would seal with a key the others lack. An older
// state (a revert: a retired key live again, the current key gone) is
// refused here as the operator refuses it, so a copy that reached the
// Secret some other way does not reach the ring in memory (#1966 review
// R3-P3-4). A source that holds another ring, an older state, or does not
// open is an error, and dst is left as it was: the node keeps starting
// from the wrapping it has.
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
	if f.Fingerprint() != have.Fingerprint() {
		return false, fmt.Errorf("%s holds another ring (fingerprint %s) than this node's (%s): not taken", src, f.Fingerprint(), have.Fingerprint())
	}
	if err := followRing(have, f); err != nil {
		return false, fmt.Errorf("%s is not a later state of this node's data ring (%v): not taken", src, err)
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
