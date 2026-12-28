package gatewaysigner

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/aerol-ai/microvm/internal/kubeapi"
	"github.com/aerol-ai/microvm/pkg/signing"
)

// The root ConfigMap (#2004). The gateways' root (RootKey) signs every
// key-set entry and revoked-token list a worker checks. A worker must
// learn the root's public half from somewhere neither the orchestrator
// nor another worker can write, or the root would add nothing: the
// orchestrator could hand it a root of its own. So the gateways publish
// it to a ConfigMap in the customer's cluster, which the chart makes and
// lets the gateways' account update (the operator's Role may only make it
// when it is missing, #2463), and every gateway and worker pod mounts it
// read-only. A pod mounts a ConfigMap of its own namespace only, so the
// gateways write one in their namespace and one in the workers'. The
// orchestrator has no access to the customer's cluster, and a worker's
// account has none to these ConfigMaps.
//
// The gateways write exactly one root: the one the Secret holds. Every
// pass makes the ConfigMap that and nothing else, so a root someone else
// added lasts one pass, if the gateways can write the ConfigMap. The root
// changes only when the Secret loses it (wiped, or put back from before
// the root existed); the old root is then dropped at once, never kept
// beside the new one: the keys it signed went with the Secret, and may be
// why the Secret was wiped. Each change is counted (the service's
// aerolvm_gateway_root_changes_total), and so is a ConfigMap that holds
// anything else and that the gateways could not write back (made
// immutable, say): aerolvm_gateway_roots{key="foreign"}. Either pages:
// any change nobody can explain is a security incident.
//
// A reader takes a list of up to MaxRoots. This release never writes two;
// a planned rotation (#2407) would publish the next root beside the
// current one before signing with it, and a node of this release must not
// read that list as unreadable and refuse every entry.
//
// Format: under RootMapKey, one line per root, "ed25519:" and the 32-byte
// public key in standard base64. Nothing else is read: a line of any other
// form makes the whole list unreadable, so a worker refuses every entry
// rather than trust a part of it.

// RootMapKey is the root ConfigMap's one data key, and the file name its
// mount shows.
const RootMapKey = "roots"

// MaxRoots is how many roots a reader takes from the ConfigMap: the
// current one and, in a planned rotation (#2407), the next.
const MaxRoots = 2

const rootPrefix = "ed25519:"

// The root ConfigMap's answers a caller acts on.
var (
	// ErrNoRootMap: the root ConfigMap does not exist. The chart makes it,
	// so the install is wrong; a gateway never makes one.
	ErrNoRootMap = errors.New("gateway signer: the root ConfigMap does not exist")
	// ErrRootMapDenied: the gateway may not read or update it.
	ErrRootMapDenied = errors.New("gateway signer: not allowed to use the root ConfigMap")
	// ErrRootMapConflict: another gateway wrote it since this one read it.
	// The next pass reads it again.
	ErrRootMapConflict = errors.New("gateway signer: the root ConfigMap changed since it was read")
	// ErrBadRoots: the ConfigMap's text is not a list FormatRoots writes.
	ErrBadRoots = errors.New("gateway signer: the root list is not readable")
)

// FormatRoots is the ConfigMap's text for roots, in order.
func FormatRoots(roots []ed25519.PublicKey) string {
	var b strings.Builder
	for _, r := range roots {
		b.WriteString(rootPrefix)
		b.WriteString(base64.StdEncoding.EncodeToString(r))
		b.WriteByte('\n')
	}
	return b.String()
}

// ParseRoots reads FormatRoots' text: no root for an empty text (the
// ConfigMap as the chart makes it). It refuses more than MaxRoots roots,
// the same root twice, and a key pkg/signing would not check with (the
// wrong size, not canonical, or of small order).
func ParseRoots(text string) ([]ed25519.PublicKey, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, nil
	}
	lines := strings.Split(text, "\n")
	if len(lines) > MaxRoots {
		return nil, fmt.Errorf("%w: %d roots, at most %d", ErrBadRoots, len(lines), MaxRoots)
	}
	out := make([]ed25519.PublicKey, 0, len(lines))
	for i, line := range lines {
		enc, ok := strings.CutPrefix(strings.TrimSpace(line), rootPrefix)
		raw, err := base64.StdEncoding.Strict().DecodeString(enc)
		if !ok || err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: line %d", ErrBadRoots, i+1)
		}
		pub := ed25519.PublicKey(raw)
		if _, err := signing.KeyID(pub); err != nil {
			return nil, fmt.Errorf("%w: line %d: %w", ErrBadRoots, i+1, err)
		}
		for _, seen := range out {
			if seen.Equal(pub) {
				return nil, fmt.Errorf("%w: line %d repeats a root", ErrBadRoots, i+1)
			}
		}
		out = append(out, pub)
	}
	return out, nil
}

// RootKeySet is the key set that checks what roots signed: the entries and
// the revoked-token lists. It refuses an empty list (signing.NewKeySet):
// with no root a node checks nothing, and never falls back to another key.
func RootKeySet(roots ...ed25519.PublicKey) (signing.KeySet, error) {
	pubs := make([]crypto.PublicKey, 0, len(roots))
	for _, r := range roots {
		pubs = append(pubs, r)
	}
	return signing.NewKeySet(pubs...)
}

// ConfigMapAPI is the two ConfigMap calls RootMap makes
// (kubeapi.KubeClient).
type ConfigMapAPI interface {
	GetConfigMap(ctx context.Context, namespace, name string) (*kubeapi.ConfigMap, error)
	UpdateConfigMap(ctx context.Context, namespace, name string, c *kubeapi.ConfigMap) (*kubeapi.ConfigMap, error)
}

var _ ConfigMapAPI = (*kubeapi.KubeClient)(nil)

// RootMap is a signer gateway's side of the root ConfigMap.
type RootMap struct {
	api       ConfigMapAPI
	namespace string
	name      string
}

// NewRootMap is the root ConfigMap namespace/name.
func NewRootMap(api ConfigMapAPI, namespace, name string) (*RootMap, error) {
	if api == nil || namespace == "" || name == "" {
		return nil, errors.New("gateway signer: a root map needs the ConfigMap API, its namespace and its name")
	}
	return &RootMap{api: api, namespace: namespace, name: name}, nil
}

// String names the ConfigMap, namespace/name, for logs.
func (m *RootMap) String() string { return m.namespace + "/" + m.name }

// RootPublish is what one Publish found and did.
type RootPublish struct {
	// Read: the ConfigMap was read, so Foreign says what it held.
	Read bool
	// Foreign: the ConfigMap as read held something other than root alone
	// or nothing: another root beside it or in its place, a list no node
	// can read, another key, any binaryData, or the immutable mark (which
	// keeps every later root change out). Nothing in normal running does
	// any of these: a wiped Secret, a Secret put back from before the
	// root, or a write from someone other than the gateways. It is decided
	// from the read, not the write, so it is set when the write then
	// fails too: the ConfigMap then still holds it, and every node that
	// mounts it takes what a root it lists signed (#2004 review).
	Foreign bool
	// Wrote: this call wrote the ConfigMap.
	Wrote bool
}

// Publish makes the ConfigMap's whole content root, listed alone. A
// ConfigMap that holds exactly that is left alone; any other is written
// over, one no node can read included.
func (m *RootMap) Publish(ctx context.Context, root ed25519.PublicKey) (RootPublish, error) {
	if len(root) != ed25519.PublicKeySize {
		return RootPublish{}, fmt.Errorf("%w: a root of %d bytes", ErrBadRoots, len(root))
	}
	cm, err := m.api.GetConfigMap(ctx, m.namespace, m.name)
	if err != nil {
		return RootPublish{}, classifyRootMap(err)
	}
	text, _, err := cm.Value(RootMapKey)
	var listed []ed25519.PublicKey
	if err == nil {
		listed, err = ParseRoots(text)
	}
	exact := err == nil && len(listed) == 1 && listed[0].Equal(root)
	res := RootPublish{Read: true}
	res.Foreign = err != nil || len(listed) > 0 && !exact || !cm.OnlyKey(RootMapKey) || cm.Immutable()
	if exact && !res.Foreign {
		return res, nil
	}
	cm.SetOnly(RootMapKey, FormatRoots([]ed25519.PublicKey{root}))
	if _, err := m.api.UpdateConfigMap(ctx, m.namespace, m.name, cm); err != nil {
		return res, classifyRootMap(err)
	}
	res.Wrote = true
	return res, nil
}

func classifyRootMap(err error) error {
	switch kubeapi.APIErrorCode(err) {
	case http.StatusNotFound:
		return fmt.Errorf("%w: %w", ErrNoRootMap, err)
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("%w: %w", ErrRootMapDenied, err)
	case http.StatusConflict:
		return fmt.Errorf("%w: %w", ErrRootMapConflict, err)
	}
	return err
}
