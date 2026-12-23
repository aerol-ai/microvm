package controller

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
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
	// AnnotationAcceptDataRing names a new ring's fingerprint, to let a
	// started cell move to it. What the old ring sealed stops opening, so
	// it is for a ring that is lost or must not be used again.
	AnnotationAcceptDataRing = "aerolvm.io/accept-data-ring"
	// VaultTokenKey is the key of dataRing.vaultTokenSecret.
	VaultTokenKey = "token"
	// nodeVaultTokenKey is the token's key in <cell>-node-data-ring.
	nodeVaultTokenKey = "vault-token"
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
		// wrapping changed by hand (checkRingChange).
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
	// new one yet (sandboxd tries it second at start). Only the same ring:
	// anything else is dropped, never passed on.
	if prev := wrapped[WrappedDataRingPrevKey]; len(prev) > 0 {
		if p, err := ringwire.Parse(prev); err == nil && p.Fingerprint == id.Fingerprint {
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
	return dataRingSource{
		id:              v1.DataRingStatus{Kind: ringWrapped, Fingerprint: id.Fingerprint, WrappingKey: id.WrappingKey()},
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
		id:   v1.DataRingStatus{Kind: ringInsecure, Fingerprint: ringwire.PlainFingerprint(raw)},
		ring: map[string][]byte{DataRingKey: key},
	}, nil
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

// checkRingChange says whether cur may replace the ring the cell
// recorded. Before the start, anything goes: no node holds a ring yet.
// After it, only the same ring (a key rotation keeps the fingerprint)
// under the same wrapping, or under the one a rewrap wrote (Phase 4a.1);
// or a new ring the annotation names; never the lab's plain ring in place
// of a wrapped one.
func checkRingChange(c *v1.AerolCluster, cur v1.DataRingStatus, started bool) *ringRefusal {
	rec := recordedRing(c)
	switch {
	case rec == nil || !started:
		return nil
	case rec.Kind == ringWrapped && cur.Kind == ringInsecure:
		return refuseRing("RingChanged", "the cell started with a wrapped data ring, and never moves to the lab's plain ring: the gateways and workers keep the ring they have; put orchestrator.remote.dataRing back")
	case rec.Kind == cur.Kind && (rec.Fingerprint == "" || rec.Fingerprint == cur.Fingerprint):
		if rec.Kind == ringWrapped && rec.WrappingKey != "" && cur.WrappingKey != rec.WrappingKey && !rewrapWrote(rec, cur.WrappingKey) {
			return refuseRing("WrappingChanged", "the cell runs on its data ring wrapped under %s, and its Secret now holds it wrapped under %s: a wrapping changes only through orchestrator.remote.dataRing.rewrapGeneration, so the gateways and workers keep the file they have. Put back the file the operator wrote (a GitOps tool may have put an older one back), or raise rewrapGeneration",
				rec.WrappingKey, orNone(cur.WrappingKey))
		}
		return nil
	case cur.Fingerprint != "" && c.Annotations[AnnotationAcceptDataRing] == cur.Fingerprint:
		return nil
	}
	return refuseRing("RingChanged", "the cell started on the %s data ring %s, and its Secret now holds the %s ring %s: a different ring cannot open what the cell sealed, so the gateways and workers keep the ring they have. Put the cell's own ring back; or, to replace it and lose what the old ring sealed, set the annotation %s: %q",
		ringWords(rec.Kind), orUnknown(rec.Fingerprint), ringWords(cur.Kind), cur.Fingerprint, AnnotationAcceptDataRing, cur.Fingerprint)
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

// sameRingID: a and b name the same ring under the same wrapping.
func sameRingID(a, b v1.DataRingStatus) bool {
	return a.Kind == b.Kind && a.Fingerprint == b.Fingerprint && a.WrappingKey == b.WrappingKey
}

// syncDataRing gives a remote cell's nodes their data ring: it records
// the ring before any node gets it, and fills the node Secrets only with
// that ring. A *ringRefusal says why it did not.
func (r *ClusterReconciler) syncDataRing(ctx context.Context, c *v1.AerolCluster, nodes []v1.AerolNode) error {
	// A record the DataRing condition alone holds moves into the status
	// first: a refusal below sets that condition False, and the record
	// must outlive it.
	if c.Status.DataRing == nil {
		c.Status.DataRing = recordedRing(c)
	}
	started := ringStarted(c, nodes)
	// The kind first, from the spec: a refused move to the lab ring makes
	// no lab ring and reads none.
	if rec := c.Status.DataRing; rec != nil && rec.Kind == ringWrapped && remoteOrchestrator(c).DataRing == nil {
		if f := checkRingChange(c, v1.DataRingStatus{Kind: ringInsecure}, started); f != nil {
			return f
		}
	}
	src, err := r.readDataRing(ctx, c)
	if err != nil {
		return err
	}
	if f := checkRingChange(c, src.id, started); f != nil {
		return f
	}
	if rec := c.Status.DataRing; rec == nil || !sameRingID(*rec, src.id) {
		switch {
		case rec != nil && rec.Fingerprint != src.id.Fingerprint:
			r.event(c, corev1.EventTypeWarning, "DataRingReplaced", fmt.Sprintf("the data ring is now %s (was %s)", src.id.Fingerprint, rec.Fingerprint))
		case rec != nil && rec.WrappingKey != src.id.WrappingKey:
			r.event(c, corev1.EventTypeNormal, "DataRingRewrapped", fmt.Sprintf("the data ring is now wrapped under %s (was %s)", src.id.WrappingKey, rec.WrappingKey))
		}
		id := src.id
		if rec != nil && rec.Fingerprint == id.Fingerprint {
			id.Rewrap = rec.Rewrap
		}
		c.Status.DataRing = &id
		// Recorded before any node Secret has it: a pod never holds a
		// ring the cell has not recorded.
		if err := r.Status().Update(ctx, c); err != nil {
			return err
		}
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
