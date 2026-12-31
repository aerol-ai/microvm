package controller

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	"github.com/aerol-ai/microvm/pkg/ringwire"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// A remote cell's data ring (Phase 4a; review P2-1, P2-3, P3-4).
//
// The gateways and workers read their ring only from Secrets the operator
// owns: <cell>-node-data-ring (the ring, and a Vault token; mounted by
// setup alone) and <cell>-node-key-store (the key store's settings, as
// environment), in each namespace they run in. The operator fills them
// from the customer's Secrets, or from the lab ring it made, and only
// while that ring is the one the cell recorded in status.dataRing before
// its first node got it. A Secret changed, made again or reverted after
// the start never reaches a pod: the cell says why (DataRing condition,
// RingChanged) and its nodes keep the ring they have.
//
//	customer's Secrets ──(ring = status.dataRing?)──▶ node Secrets ──▶ setup ──▶ /etc/sandboxd
//	                                   no: condition, node Secrets unchanged

const (
	// AnnotationAcceptDataRing names a move the state model refuses
	// (acceptName: the ring's fingerprint and key set, and the key set the
	// cell moves from), to let a started cell take it anyway. Once taken,
	// the cell is no longer at the "from" state, so the value lets nothing
	// else through. What the ring cannot open stops opening, so it is for
	// a ring that is lost or must not be used again.
	AnnotationAcceptDataRing = "aerolvm.io/accept-data-ring"
	// VaultTokenKey is the key of dataRing.vaultTokenSecret.
	VaultTokenKey = "token"
	// nodeVaultTokenKey is the token's key in <cell>-node-data-ring.
	nodeVaultTokenKey = "vault-token"
	// VaultCAKey is the key of dataRing.vaultCASecret: the CA bundle
	// (PEM) sandboxd trusts the Vault server by.
	VaultCAKey = "ca.crt"
	// nodeVaultCAKey is the CA bundle's key in <cell>-node-data-ring.
	nodeVaultCAKey = "vault-ca.crt"
	// vaultCAFile is where setup copies it (SB_SECRET_VAULT_CACERT).
	vaultCAFile = "/etc/sandboxd/vault-ca.crt"
	// vaultTokenFile and labRingFile are where setup copies the token and
	// a lab's plain ring, owner-only, next to dataRingFile.
	vaultTokenFile = "/etc/sandboxd/vault.token"
	labRingFile    = "/etc/sandboxd/data-ring.key"
	// AnnotationCopiedFrom marks a copy the operator made in the worker
	// namespace: <namespace>/<cell> of the AerolCluster it belongs to.
	AnnotationCopiedFrom = "aerolvm.io/copied-from"
	// The data ring's kinds, as status.dataRing.kind and the DataRing
	// condition's reason name them.
	ringWrapped  = "Wrapped"
	ringInsecure = "Insecure"
	// providerAWSKMS and providerVault are the key stores a remote cell's
	// ring may be wrapped by (dataRing.provider).
	providerAWSKMS = "awskms"
	providerVault  = "vault"
)

// NodeDataRingSecret holds what setup copies for sandboxd: the wrapped
// ring (or a lab's plain one) and a Vault token.
func NodeDataRingSecret(cluster string) string { return cluster + "-node-data-ring" }

// NodeKeyStoreSecret holds the key store's settings the nodes get as
// environment.
func NodeKeyStoreSecret(cluster string) string { return cluster + "-node-key-store" }

// ringRefusal is why a remote cell's data ring is not given to its nodes: a
// reason and a message for the DataRing condition.
type ringRefusal struct{ reason, why string }

func (f *ringRefusal) Error() string { return f.why }

func refuseRing(reason, format string, args ...any) *ringRefusal {
	return &ringRefusal{reason: reason, why: fmt.Sprintf(format, args...)}
}

// dataRingSource is the ring the customer's side holds now: its name, and
// the node Secrets' content made from it.
type dataRingSource struct {
	id       v1.DataRingStatus
	ring     map[string][]byte
	keyStore map[string][]byte
	// wire is what the wrapped file says about itself (ringwire); zero for
	// a lab ring.
	wire ringwire.Identity
	// resourceVersion is wrappedKeySecret's.
	resourceVersion string
}

// dataRingProvider is dataRing.provider with its default.
func dataRingProvider(d *v1.DataRingSpec) string {
	if d.Provider == "" {
		return providerAWSKMS
	}
	return d.Provider
}

// checkDataRingProvider is the spec half of the provider rule
// (refuseOrchestrator).
func checkDataRingProvider(d *v1.DataRingSpec) string {
	switch p := dataRingProvider(d); p {
	case providerAWSKMS, providerVault:
	case "pkcs11":
		return "orchestrator.remote.dataRing.provider pkcs11 is not supported by the operator yet: sandboxd would need the vendor's PKCS#11 module in its image and a PIN file, which the operator cannot give the nodes; use awskms or vault"
	default:
		return fmt.Sprintf("orchestrator.remote.dataRing.provider %q is not awskms or vault", p)
	}
	if t := d.VaultTokenSecret; t != nil {
		if t.Name == "" {
			return "orchestrator.remote.dataRing.vaultTokenSecret.name is empty"
		}
		if dataRingProvider(d) != providerVault {
			return "orchestrator.remote.dataRing.vaultTokenSecret is for provider vault only"
		}
	}
	if s := d.VaultCASecret; s != nil {
		if s.Name == "" {
			return "orchestrator.remote.dataRing.vaultCASecret.name is empty"
		}
		if dataRingProvider(d) != providerVault {
			return "orchestrator.remote.dataRing.vaultCASecret is for provider vault only"
		}
	}
	return ""
}

// readDataRing reads the ring the nodes would get now. A *ringRefusal names
// what is wrong with it; any other error is the API's.
func (r *ClusterReconciler) readDataRing(ctx context.Context, c *v1.AerolCluster) (dataRingSource, error) {
	d := remoteOrchestrator(c).DataRing
	if d == nil {
		return r.readLabRing(ctx, c)
	}
	var rv string
	get := func(name string) (map[string][]byte, error) {
		var s corev1.Secret
		// Past the cache: right after a rewrap wrote wrappedKeySecret, a
		// cached read could still show the old file and refuse it as a
		// wrapping changed by hand (decideRing).
		err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: name}, &s)
		if apierrors.IsNotFound(err) {
			return nil, refuseRing("NoDataRing", "the data ring: %v", err)
		}
		if name == d.WrappedKeySecret.Name {
			rv = s.ResourceVersion
		}
		return s.Data, err
	}
	wrapped, err := get(d.WrappedKeySecret.Name)
	if err != nil {
		return dataRingSource{}, err
	}
	raw := wrapped[WrappedDataRingKey]
	if len(raw) == 0 {
		return dataRingSource{}, refuseRing("NoDataRing", "secret %s has no %q: put the wrapped data ring (sandboxd key wrap --generate --seed) there", d.WrappedKeySecret.Name, WrappedDataRingKey)
	}
	id, err := ringwire.Parse(raw)
	if err != nil {
		return dataRingSource{}, refuseRing("NoDataRing", "secret %s's %q is not a wrapped data ring (%v): put the file sandboxd key wrap --generate --seed wrote there, unchanged", d.WrappedKeySecret.Name, WrappedDataRingKey, err)
	}
	settings, err := get(d.KeyStoreSecret.Name)
	if err != nil {
		return dataRingSource{}, err
	}
	keyStore, why := keyStoreSettings(d, settings)
	if why != "" {
		return dataRingSource{}, refuseRing("NoDataRing", "%s", why)
	}
	if id.Provider != "" && id.Provider != dataRingProvider(d) {
		return dataRingSource{}, refuseRing("NoDataRing", "secret %s's ring is wrapped by %s, and orchestrator.remote.dataRing.provider is %s", d.WrappedKeySecret.Name, id.Provider, dataRingProvider(d))
	}
	ring := map[string][]byte{WrappedDataRingKey: raw}
	// The wrapping before the last rewrap, for a node that cannot open the
	// new one yet (sandboxd tries it second at start). Only the same ring
	// with the same keys in the same states, another wrapping of them:
	// a rotation step written to "wrapped" alone (kubectl edit, a patch, a
	// three-way apply) leaves prev at the state before it, and a node that
	// started from that would seal with a key that is not the current one
	// (#1966 review R3-P2-1). Anything else is dropped, never passed on.
	if prev := wrapped[WrappedDataRingPrevKey]; len(prev) > 0 {
		if p, err := ringwire.Parse(prev); err == nil && p.Fingerprint == id.Fingerprint && p.Shape == id.Shape {
			ring[WrappedDataRingPrevKey] = prev
		}
	}
	if t := d.VaultTokenSecret; t != nil {
		tok, err := get(t.Name)
		if err != nil {
			return dataRingSource{}, err
		}
		if len(strings.TrimSpace(string(tok[VaultTokenKey]))) == 0 {
			return dataRingSource{}, refuseRing("NoDataRing", "secret %s has no %q: put the Vault token the gateways and workers unwrap with there", t.Name, VaultTokenKey)
		}
		ring[nodeVaultTokenKey] = tok[VaultTokenKey]
	}
	if s := d.VaultCASecret; s != nil {
		ca, err := get(s.Name)
		if err != nil {
			return dataRingSource{}, err
		}
		bundle, why := vaultCABundle(ca[VaultCAKey])
		if why != "" {
			return dataRingSource{}, refuseRing("NoDataRing", "secret %s's %q %s: put only the CA bundle the gateways and workers trust the Vault server by there", s.Name, VaultCAKey, why)
		}
		ring[nodeVaultCAKey] = bundle
	}
	return dataRingSource{
		id:              ringStatus(ringWrapped, id),
		ring:            ring,
		keyStore:        keyStore,
		wire:            id,
		resourceVersion: rv,
	}, nil
}

// readLabRing reads, or makes, a lab cell's plain ring. Once the cell has
// recorded a lab ring it is never made again: a new one would open nothing
// the old one sealed.
func (r *ClusterReconciler) readLabRing(ctx context.Context, c *v1.AerolCluster) (dataRingSource, error) {
	var key []byte
	if rec := recordedRing(c); rec == nil || rec.Kind != ringInsecure {
		k, err := r.ensureMadeKey(ctx, c, DataRingSecret(c.Name), DataRingKey)
		if err != nil {
			return dataRingSource{}, err
		}
		key = k
	} else {
		var s corev1.Secret
		err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: DataRingSecret(c.Name)}, &s)
		if apierrors.IsNotFound(err) {
			return dataRingSource{}, refuseRing("RingMissing", "secret %s, the lab's data ring, is gone: the nodes keep the ring they have, and a new one would open nothing they sealed; put it back", DataRingSecret(c.Name))
		}
		if err != nil {
			return dataRingSource{}, err
		}
		key = s.Data[DataRingKey]
	}
	raw, err := base64.StdEncoding.DecodeString(string(key))
	if err != nil || len(raw) != 32 {
		return dataRingSource{}, refuseRing("NoDataRing", "secret %s's %q is not a 32-byte key in base64", DataRingSecret(c.Name), DataRingKey)
	}
	return dataRingSource{
		id:   labRingStatus(raw),
		ring: map[string][]byte{DataRingKey: key},
	}, nil
}

// vaultCABundle is raw's CA certificates, written out again, or why raw
// is refused: at least one certificate, and nothing but certificates. A
// key put in the Secret by mistake would otherwise reach every gateway
// and worker, and text pem.Decode skips (a broken block too) is left
// out. A CA file sandboxd would refuse (pkg/secrets vaultHTTPClient) is
// refused here, where the cell's status can say so. aerolvm k8s install
// --vault-ca-file checks the same.
func vaultCABundle(raw []byte) ([]byte, string) {
	var out []byte
	for rest := raw; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, "holds a " + b.Type + ", not only certificates"
		}
		if _, err := x509.ParseCertificate(b.Bytes); err != nil {
			return nil, fmt.Sprintf("holds a certificate that does not parse (%v)", err)
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.Bytes})...)
	}
	if len(out) == 0 {
		return nil, "holds no PEM certificate"
	}
	return out, ""
}

// keyStoreSettings is keyStoreSecret's content the nodes get, or why it
// is refused. Settings only: whatever is here lands in the nodes'
// environment and in sandboxd.env, so a credential is refused, not
// passed on. AWS credentials come from the nodes' service account, and a
// Vault token from vaultTokenSecret, which only setup mounts.
func keyStoreSettings(d *v1.DataRingSpec, in map[string][]byte) (map[string][]byte, string) {
	provider := strings.TrimSpace(string(in["SB_SECRET_PROVIDER"]))
	if provider == "" {
		return nil, fmt.Sprintf("secret %s has no SB_SECRET_PROVIDER: it holds the key store settings the gateways and workers unwrap the data ring with", d.KeyStoreSecret.Name)
	}
	if provider != dataRingProvider(d) {
		return nil, fmt.Sprintf("secret %s says SB_SECRET_PROVIDER=%s, and orchestrator.remote.dataRing.provider is %s: make them the same", d.KeyStoreSecret.Name, provider, dataRingProvider(d))
	}
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := map[string][]byte{}
	for _, k := range keys {
		if why := refusedSetting(d, k); why != "" {
			return nil, fmt.Sprintf("secret %s has %s: %s", d.KeyStoreSecret.Name, k, why)
		}
		out[k] = in[k]
	}
	return out, ""
}

func refusedSetting(d *v1.DataRingSpec, k string) string {
	const settingsOnly = "it holds only the key store's settings (SB_SECRET_* and AWS_* such as AWS_REGION), never a credential: the nodes' service account brings AWS credentials, and dataRing.vaultTokenSecret the Vault token"
	switch {
	case k == "AWS_ACCESS_KEY_ID" || k == "AWS_SECRET_ACCESS_KEY" || k == "AWS_SESSION_TOKEN":
		return settingsOnly
	case strings.HasPrefix(k, "SB_SECRET_PKCS11_"):
		return "pkcs11 is not supported by the operator yet"
	case k == "SB_SECRET_VAULT_TOKEN_FILE" && d.VaultTokenSecret != nil:
		return "the operator sets it for dataRing.vaultTokenSecret; set one or the other"
	case k == "SB_SECRET_VAULT_CACERT" && d.VaultCASecret != nil:
		return "the operator sets it for dataRing.vaultCASecret; set one or the other"
	case strings.HasPrefix(k, "SB_SECRET_") || strings.HasPrefix(k, "AWS_"):
		return ""
	}
	return settingsOnly
}

// recordedRing is the ring the cell started with: status.dataRing or, for
// a status written before the field, the kind the DataRing condition
// names.
func recordedRing(c *v1.AerolCluster) *v1.DataRingStatus {
	if c.Status.DataRing != nil {
		return c.Status.DataRing
	}
	if cond := meta.FindStatusCondition(c.Status.Conditions, CondDataRing); cond != nil && cond.Status == metav1.ConditionTrue &&
		(cond.Reason == ringWrapped || cond.Reason == ringInsecure) {
		return &v1.DataRingStatus{Kind: cond.Reason}
	}
	return nil
}

// ringStarted: some node may hold the ring, and may have sealed with it.
// Once the orchestrator answered, or once any node exists, whichever is
// first; never false again, not even with every node gone, since what
// they sealed outlives them.
func ringStarted(c *v1.AerolCluster, nodes []v1.AerolNode) bool {
	return meta.IsStatusConditionTrue(c.Status.Conditions, CondBootstrapped) || len(nodes) > 0
}

// ringStatus is status.dataRing for a ring file's identity.
func ringStatus(kind string, id ringwire.Identity) v1.DataRingStatus {
	keys := make([]v1.DataRingKey, 0, len(id.Keys))
	for _, k := range id.Keys {
		keys = append(keys, v1.DataRingKey{ID: int64(k.ID), State: k.State, Check: hex.EncodeToString(k.Check), Version: k.Version})
	}
	return v1.DataRingStatus{Kind: kind, Fingerprint: id.Fingerprint, WrappingKey: id.WrappingKey(), Keys: keys, CurrentKey: int64(id.Current)}
}

// labRingStatus is status.dataRing for a lab's plain ring: one key.
func labRingStatus(key []byte) v1.DataRingStatus {
	return ringStatus(ringInsecure, ringwire.Identity{Fingerprint: ringwire.PlainFingerprint(key), Keys: ringwire.PlainKeys(key)})
}

// ringKeys reads status.dataRing's keys back; false when there are none,
// or when one does not read (a status edited by hand).
func ringKeys(st *v1.DataRingStatus) ([]ringwire.Key, bool) {
	if st == nil || len(st.Keys) == 0 {
		return nil, false
	}
	keys := make([]ringwire.Key, 0, len(st.Keys))
	for _, k := range st.Keys {
		check, err := hex.DecodeString(k.Check)
		if err != nil || len(check) != 16 || k.ID < 0 || k.ID > math.MaxUint32 {
			return nil, false
		}
		keys = append(keys, ringwire.Key{ID: uint32(k.ID), State: k.State, Check: check, Version: k.Version})
	}
	return keys, true
}

// acceptName is what AnnotationAcceptDataRing says to let cur in over the
// record rec: cur's fingerprint and key set, then a digest of where the
// cell is now, the record's key set and the last value it used, and of
// cur's wrapping (ringwire.Identity.Wrapping, "" for a lab ring). The
// fingerprint alone would not do: a copy from before a rotation has the
// same one. The digest makes a value good for one move: once it is used,
// the record holds it as AcceptedOverride, so every value named after
// that differs from it. A used value, left on the cell or put back later
// with the same old Secret (a GitOps revert of both), never matches
// again, even once the cell is back at the state it moved from (#1966
// review R3-P3-1); the same move made again on purpose needs the new
// value its refusal names.
//
// The wrapping makes a value name one file, not every file with those
// keys. WrappingChanged is the one refusal where the keys are the same:
// without it, the value named for the file the admin looked at would also
// let in another wrapping of the same keys that lands in the Secret before
// the annotation does, a file the operator cannot open to check (#1995).
func acceptName(rec *v1.DataRingStatus, cur v1.DataRingStatus, wrapping string) string {
	to, _ := ringKeys(&cur)
	h := sha256.New()
	h.Write([]byte("aerolvm accept-data-ring from\x00"))
	if rec != nil {
		if keys, ok := ringKeys(rec); ok {
			h.Write([]byte(ringwire.KeySetName(keys)))
		}
		h.Write([]byte{0})
		h.Write([]byte(rec.AcceptedOverride))
	}
	h.Write([]byte("\x00wrapping\x00"))
	h.Write([]byte(wrapping))
	return cur.Fingerprint + "/" + ringwire.KeySetName(to) + "/" + hex.EncodeToString(h.Sum(nil)[:8])
}

// ringEvent is an event a data ring change raises once it is recorded.
type ringEvent struct{ typ, reason, msg string }

// decideRing says what becomes of status.dataRing when the customer's side
// holds cur: the record to keep and what to say, or a refusal. rec is the
// record (nil: none); started says whether a node may hold it.
//
// Before the start, anything goes: no node holds a ring yet. After it, the
// ring must be a later state of the recorded one (ringwire.Follow: the
// same key under each id, the current key's id never lower, a retired key
// never back), so a stage, a promote, a retire and a rewrap go through,
// and a copy from before any of them does not (#1955 review R2-P2-1). A
// record with no key list, or none at all, lets nothing through. The lab's
// plain ring never replaces a wrapped one. Everything else is refused,
// unless AnnotationAcceptDataRing names this move exactly (acceptName).
// wrapping is cur's file's wrapping digest (ringwire.Identity.Wrapping),
// which only the override value uses: the record does not keep it.
func decideRing(c *v1.AerolCluster, rec *v1.DataRingStatus, cur v1.DataRingStatus, wrapping string, started bool) (v1.DataRingStatus, []ringEvent, *ringRefusal) {
	accept := c.Annotations[AnnotationAcceptDataRing]
	if !started {
		var events []ringEvent
		if rec != nil && rec.Fingerprint != "" && rec.Fingerprint != cur.Fingerprint {
			events = append(events, ringEvent{corev1.EventTypeWarning, "DataRingReplaced", fmt.Sprintf("the data ring is now %s (was %s); no node held the old one", cur.Fingerprint, rec.Fingerprint)})
		}
		return cur, events, nil
	}
	override := func(f *ringRefusal) (v1.DataRingStatus, []ringEvent, *ringRefusal) {
		name := acceptName(rec, cur, wrapping)
		if accept != name {
			f.why += fmt.Sprintf(". The gateways and workers keep the ring they have. To give them this ring anyway, and lose what it cannot open, set the annotation %s: %q", AnnotationAcceptDataRing, name)
			return v1.DataRingStatus{}, nil, f
		}
		next := cur
		next.AcceptedOverride = name
		return next, []ringEvent{{corev1.EventTypeWarning, "DataRingOverride", fmt.Sprintf("the annotation %s let the data ring %s in: %s", AnnotationAcceptDataRing, name, f.why)}}, nil
	}
	switch {
	case rec == nil:
		return override(refuseRing("RingUnknown", "status.dataRing is empty, and the cell has started or a node Secret %s is left from before it (a restore without status, or the cell made again): nothing the operator can read as this cell's says which data ring the gateways and workers hold", NodeDataRingSecret(c.Name)))
	case rec.Kind == ringWrapped && cur.Kind == ringInsecure:
		return v1.DataRingStatus{}, nil, refuseWrappedToLab()
	case rec.Kind != cur.Kind:
		return override(refuseRing("RingChanged", "the cell started on the %s data ring %s, and its Secret now holds the %s ring %s: a different ring cannot open what the cell sealed", ringWords(rec.Kind), orUnknown(rec.Fingerprint), ringWords(cur.Kind), cur.Fingerprint))
	}
	from, ok := ringKeys(rec)
	if !ok {
		return override(refuseRing("RingUnknown", "status.dataRing names the ring %s but not its keys, and the nodes' own Secret %s does not confirm it", orUnknown(rec.Fingerprint), NodeDataRingSecret(c.Name)))
	}
	to, _ := ringKeys(&cur)
	step, keys, err := ringwire.Follow(from, to)
	if err != nil {
		return override(refuseRing("RingChanged", "the cell's data ring %s is at key %d, and its Secret now holds %s at key %d, which is not a later state of it (%v)", rec.Fingerprint, rec.CurrentKey, cur.Fingerprint, cur.CurrentKey, err))
	}
	next := ringStatus(cur.Kind, ringwire.Identity{Keys: keys, Current: uint32(cur.CurrentKey)})
	// The ring's own name: a step never moves it (new keys go above the
	// first), though a file that leaves its first key out has another.
	next.Fingerprint, next.WrappingKey = rec.Fingerprint, cur.WrappingKey
	next.AcceptedOverride = rec.AcceptedOverride
	var events []ringEvent
	// The same keys may still be an older file: a wrapping the operator did
	// not write (dataRing.rewrapGeneration, Phase 4a.1) is refused, so a
	// GitOps tool that puts back a file wrapped under an older key does
	// not reach the nodes. A key staged after a Vault transit rotate is
	// wrapped under the newer version, which changes the wrapping too: that
	// step goes through on its own (vaultStageWrapping, #1993). Any other
	// right file needs the override (#1966 review R3-P3-5/6).
	if rec.Kind == ringWrapped && rec.WrappingKey != "" && cur.WrappingKey != rec.WrappingKey && !rewrapWrote(rec, cur.WrappingKey) && !vaultStageWrapping(rec, cur) {
		took, ev, f := override(refuseRing("WrappingChanged", "the cell's data ring is wrapped under %s, and its Secret now holds it wrapped under %s, which the operator did not write. A rewrap (orchestrator.remote.dataRing.rewrapGeneration) rewraps the file the nodes hold now, not this one. Put back the file the operator wrote (a GitOps tool may have put an older one back); or, if this file is right, let it in",
			rec.WrappingKey, orNone(cur.WrappingKey)))
		if f != nil {
			return took, nil, f
		}
		next.AcceptedOverride = took.AcceptedOverride
		events = append(events, ev...)
	}
	if len(step.Staged) > 0 || step.Promoted {
		events = append(events, ringEvent{corev1.EventTypeNormal, "DataRingRotated", fmt.Sprintf("the data ring %s: keys %v staged, key %d current", next.Fingerprint, step.Staged, next.CurrentKey)})
	}
	if len(step.Retired) > 0 {
		events = append(events, ringEvent{corev1.EventTypeNormal, "DataRingKeyRetired", fmt.Sprintf("the data ring %s: keys %v retired; the gateways and workers no longer hold them, and anything still sealed with them stops opening", next.Fingerprint, step.Retired)})
	}
	if rec.WrappingKey != next.WrappingKey {
		events = append(events, ringEvent{corev1.EventTypeNormal, "DataRingRewrapped", fmt.Sprintf("the data ring is now wrapped under %s (was %s)", next.WrappingKey, rec.WrappingKey)})
	}
	return next, events, nil
}

// vaultStageWrapping reports whether cur changes rec's wrapping only the
// way a Vault rotation step does (#1993): the same provider (vault) and
// transit key, every key both hold live under the version rec records for
// it, and each key new in this step under a version no older than rec's
// newest. A key that leaves (a retire) takes its version with it.
//
// Per key, not the version list: a record at [vault:v2] after a rewrap and
// an older file at [vault:v1 vault:v2] put back only adds a version to
// the list, but key 0 goes back from v2 to v1. A record from before the
// per-key versions (no version on a live key) passes nothing here, not
// even a file whose keys name no version either; the operator's next pass
// over the file it holds records them (decideRing returns the file's
// status).
func vaultStageWrapping(rec *v1.DataRingStatus, cur v1.DataRingStatus) bool {
	base := func(wk string) string {
		if i := strings.Index(wk, " ["); i >= 0 {
			return wk[:i]
		}
		return wk
	}
	if base(rec.WrappingKey) != base(cur.WrappingKey) || !strings.HasPrefix(cur.WrappingKey, providerVault+" ") {
		return false
	}
	held := map[int64]string{}
	newest := 0
	for _, k := range rec.Keys {
		if k.State == ringwire.StateRetired {
			continue
		}
		n, ok := vaultVersion(k.Version)
		if !ok {
			return false
		}
		held[k.ID] = k.Version
		newest = max(newest, n)
	}
	for _, k := range cur.Keys {
		if k.State == ringwire.StateRetired {
			continue
		}
		if v, ok := held[k.ID]; ok {
			if v != k.Version {
				return false
			}
			continue
		}
		if n, ok := vaultVersion(k.Version); !ok || n < newest {
			return false
		}
	}
	return true
}

// vaultVersion is the number of a Vault Transit version, "vault:v3" → 3.
func vaultVersion(v string) (int, bool) {
	num, ok := strings.CutPrefix(v, ringwire.TagVault+"v")
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(num)
	return n, err == nil && n > 0
}

// refuseWrappedToLab: never, not even with the annotation.
func refuseWrappedToLab() *ringRefusal {
	return refuseRing("RingChanged", "the cell started with a wrapped data ring, and never moves to the lab's plain ring: the gateways and workers keep the ring they have; put orchestrator.remote.dataRing back")
}

func ringWords(kind string) string {
	if kind == ringInsecure {
		return "lab's plain"
	}
	return "wrapped"
}

func orUnknown(s string) string {
	if s == "" {
		return "(fingerprint not recorded)"
	}
	return s
}

func orNone(s string) string {
	if s == "" {
		return "(nothing named)"
	}
	return s
}

// nodeRingRecord is status.dataRing rebuilt from the ring the nodes were
// given, the operator's own <cell>-node-data-ring, for a record that is
// lost (a restore of the cell without its status) or has no key list
// (written before there was one). It reads the cell's namespace first,
// then the worker namespace, whose copy outlives the cell (no owner
// reference: a cell deleted and made again finds it). nil when there is
// none to trust: then decideRing lets no ring through until an admin names
// one. seen says a Secret of that name is there at all, this cell's or
// not: some pod may hold its ring (#1966 review R3-P3-3).
func (r *ClusterReconciler) nodeRingRecord(ctx context.Context, c *v1.AerolCluster) (rec *v1.DataRingStatus, seen bool, err error) {
	from := c.Namespace + "/" + c.Name
	for _, ns := range r.nodeNamespaces(c) {
		var s corev1.Secret
		err := r.Get(ctx, types.NamespacedName{Namespace: ns, Name: NodeDataRingSecret(c.Name)}, &s)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return nil, seen, err
		}
		seen = true
		if !ownedCopy(&s, c, from) {
			continue
		}
		if st := nodeRingStatus(s.Data); st != nil {
			return st, true, nil
		}
	}
	return nil, seen, nil
}

// nodeRingStatus reads a node Secret's ring: nil when it does not read.
func nodeRingStatus(data map[string][]byte) *v1.DataRingStatus {
	if raw := data[WrappedDataRingKey]; len(raw) > 0 {
		id, err := ringwire.Parse(raw)
		if err != nil {
			return nil
		}
		st := ringStatus(ringWrapped, id)
		return &st
	}
	key, err := base64.StdEncoding.DecodeString(string(data[DataRingKey]))
	if err != nil || len(key) != 32 {
		return nil
	}
	st := labRingStatus(key)
	return &st
}

// syncDataRing gives a remote cell's nodes their data ring: it records
// the ring before any node gets it, and fills the node Secrets only with
// a ring decideRing lets through. A *ringRefusal says why it did not.
func (r *ClusterReconciler) syncDataRing(ctx context.Context, c *v1.AerolCluster, nodes []v1.AerolNode) error {
	// The record as read, before this pass moves it in memory: what a read
	// past the cache must still show (ringRecordFresh).
	read := c.Status.DataRing.DeepCopy()
	// A record the DataRing condition alone holds moves into the status
	// first: a refusal below sets that condition False, and the record
	// must outlive it.
	if c.Status.DataRing == nil {
		c.Status.DataRing = recordedRing(c)
	}
	started := ringStarted(c, nodes)
	// A record lost, or with no key list: rebuilt from what the nodes
	// hold, if that is the same ring the record names. With no record at
	// all this runs before the start too: a restore without status that
	// the operator reconciles before the AerolNodes are back would else
	// take any ring (#1966 review R3-P3-3).
	if rec := c.Status.DataRing; rec == nil || (started && len(rec.Keys) == 0) {
		got, seen, err := r.nodeRingRecord(ctx, c)
		if err != nil {
			return err
		}
		// A node Secret left from before the record says some pod may
		// hold its ring: the cell counts as started.
		if rec == nil && seen {
			started = true
		}
		if got != nil && (rec == nil || (rec.Kind == got.Kind && (rec.Fingerprint == "" || rec.Fingerprint == got.Fingerprint))) {
			lost := "was empty"
			if rec != nil {
				got.AcceptedOverride, got.Rewrap = rec.AcceptedOverride, rec.Rewrap
				lost = "had no key list"
			}
			r.event(c, corev1.EventTypeNormal, "DataRingRecordRebuilt", fmt.Sprintf("status.dataRing %s; rebuilt from the nodes' Secret %s: the ring %s at key %d", lost, NodeDataRingSecret(c.Name), got.Fingerprint, got.CurrentKey))
			c.Status.DataRing = got
		}
	}
	// The kind first, from the spec: a refused move to the lab ring makes
	// no lab ring and reads none.
	if rec := c.Status.DataRing; started && rec != nil && rec.Kind == ringWrapped && remoteOrchestrator(c).DataRing == nil {
		return refuseWrappedToLab()
	}
	src, err := r.readDataRing(ctx, c)
	if err != nil {
		return err
	}
	next, events, f := decideRing(c, c.Status.DataRing, src.id, src.wire.Wrapping, started)
	if f != nil {
		return f
	}
	// The rewrap under way (Phase 4a.1) belongs to the ring, not to one
	// state of it: it stays across a rotation step, and goes with the ring.
	if rec := c.Status.DataRing; rec != nil && rec.Fingerprint == next.Fingerprint {
		next.Rewrap = rec.Rewrap
	}
	if rec := c.Status.DataRing; rec == nil || !apiequality.Semantic.DeepEqual(*rec, next) {
		c.Status.DataRing = &next
		// Recorded before any node Secret has it: a pod never holds a
		// ring the cell has not recorded.
		if err := r.Status().Update(ctx, c); err != nil {
			return err
		}
	} else if started {
		if err := r.ringRecordFresh(ctx, c, read); err != nil {
			return err
		}
	}
	for _, e := range events {
		r.event(c, e.typ, e.reason, e.msg)
	}
	for _, ns := range r.nodeNamespaces(c) {
		if err := r.writeNodeSecret(ctx, c, ns, NodeDataRingSecret(c.Name), src.ring); err != nil {
			return err
		}
		if src.keyStore != nil {
			if err := r.writeNodeSecret(ctx, c, ns, NodeKeyStoreSecret(c.Name), src.keyStore); err != nil {
				return err
			}
		}
	}
	// After the node Secrets: a rewrap Job reads the ring from them.
	return r.syncRewrap(ctx, c, src)
}

// ringRecordFresh says the cell still holds the record read, past the
// cache. A pass that writes status needs no such read: the update carries
// the resourceVersion, and the API server refuses a stale one. A pass that
// writes none would fill the node Secrets on a read alone, and that read
// may be older than the operator's own last status write (an informer
// that has not caught up). With the customer's Secret put back to that
// same older copy, the record and the Secret agree, and the node Secrets
// would go back with them (#1966 review R3-P3-2). The conflict retries the
// pass on a fresh read.
func (r *ClusterReconciler) ringRecordFresh(ctx context.Context, c *v1.AerolCluster, read *v1.DataRingStatus) error {
	var live v1.AerolCluster
	if err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: c.Name}, &live); err != nil {
		return err
	}
	if !apiequality.Semantic.DeepEqual(live.Status.DataRing, read) {
		return apierrors.NewConflict(v1.GroupVersion.WithResource("aerolclusters").GroupResource(), c.Name,
			errors.New("status.dataRing moved since this pass read the cell; the node Secrets wait for a fresh read"))
	}
	return nil
}

// nodeNamespaces are the namespaces a remote cell's nodes run in: the
// cell's (gateways), and the worker namespace when it is another.
func (r *ClusterReconciler) nodeNamespaces(c *v1.AerolCluster) []string {
	if r.WorkerNamespace == "" || r.WorkerNamespace == c.Namespace {
		return []string{c.Namespace}
	}
	return []string{c.Namespace, r.WorkerNamespace}
}

// writeNodeSecret writes a Secret the operator owns for the cell's nodes.
// In the cell's namespace it carries an owner reference to the cell. In
// the worker namespace it cannot (an owner reference does not cross
// namespaces: the garbage collector would treat the owner as gone and
// delete the copy), so it carries the cell's labels and
// AnnotationCopiedFrom instead. A Secret of that name that is neither is
// someone else's: refused, never overwritten (review P3-4).
func (r *ClusterReconciler) writeNodeSecret(ctx context.Context, c *v1.AerolCluster, ns, name string, data map[string][]byte) error {
	dst := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns}}
	from := c.Namespace + "/" + c.Name
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, dst, func() error {
		if dst.ResourceVersion != "" && !ownedCopy(dst, c, from) {
			r.event(c, corev1.EventTypeWarning, "SecretNotOurs", fmt.Sprintf("secret %s/%s is not this cell's: the operator does not overwrite it", ns, name))
			return refuseRing("SecretNotOurs", "secret %s/%s is there and is not this cell's (no owner reference, no %s=%s): the operator does not overwrite it; move it out of the way", ns, name, AnnotationCopiedFrom, from)
		}
		dst.Labels = clusterLabels(c)
		dst.Data = data
		if ns == c.Namespace {
			return controllerutil.SetControllerReference(c, dst, r.Scheme)
		}
		if dst.Annotations == nil {
			dst.Annotations = map[string]string{}
		}
		dst.Annotations[AnnotationCopiedFrom] = from
		return nil
	})
	return err
}

func ownedCopy(s metav1.Object, c *v1.AerolCluster, from string) bool {
	if s.GetNamespace() == c.Namespace {
		return metav1.IsControlledBy(s, c)
	}
	return s.GetAnnotations()[AnnotationCopiedFrom] == from && s.GetLabels()[LabelCluster] == c.Name
}

// isRefusal reports a *ringRefusal in err.
func isRefusal(err error) (*ringRefusal, bool) {
	var f *ringRefusal
	ok := errors.As(err, &f)
	return f, ok
}
