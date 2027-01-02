package controller

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/restorewire"
)

// Every refusal code of `sandboxd restore --bootstrap` has the operator's
// text, and each names a section the runbook has.
func TestRestoreRefusalsCoverEveryCode(t *testing.T) {
	book, err := os.ReadFile("../../../setup/runbooks/backup-restore.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range restorewire.Codes {
		h, ok := restoreRefusals[code]
		if !ok {
			t.Errorf("%s has no text in restoreRefusals", code)
			continue
		}
		if !strings.Contains(string(book), "## "+h.section+"\n") {
			t.Errorf("%s names the runbook section %q, which the runbook does not have", code, h.section)
		}
	}
	if len(restoreRefusals) != len(restorewire.Codes) {
		t.Errorf("restoreRefusals has %d codes, sandboxd %d", len(restoreRefusals), len(restorewire.Codes))
	}
}

// What the restore pod's end shows on the cell: a row per code, then one
// for a code this operator does not know, then the ends that are not a
// refusal.
func TestRestoreRefusal(t *testing.T) {
	line := func(code string) string {
		return "restoring\nWARNING: x\n" + restorewire.Line(code, "the why from sandboxd") + "\n"
	}
	bootstrap, startOver, logVolume := runbook(runbookBootstrap), runbook(runbookStartOver), runbook(runbookLogVolume)
	for _, tc := range []struct {
		name, out   string
		exit        int32
		reason      string
		has         []string
		notRefusal  bool
		noSandboxdY bool
	}{
		{name: "ChecksumMismatch", exit: 3, out: line(restorewire.Checksum), reason: "ChecksumMismatch", has: []string{"restoreFrom.sha256", bootstrap}},
		{name: "TargetNotEmpty", exit: 3, out: line(restorewire.TargetNotEmpty), reason: "TargetNotEmpty", has: []string{"already holds a node", bootstrap}},
		{name: "BadArchive", exit: 3, out: line(restorewire.BadArchive), reason: "BadArchive", has: []string{"not a usable backup", bootstrap}},
		{name: "NoClusterID", exit: 3, out: line(restorewire.NoClusterID), reason: "NoClusterID", has: []string{"older sandboxd", bootstrap}},
		{name: "ClusterIDMismatch", exit: 3, out: line(restorewire.ClusterID), reason: "ClusterIDMismatch", has: []string{"restoreFrom.clusterID", bootstrap}},
		{name: "NodeIDMismatch", exit: 3, out: line(restorewire.NodeID), reason: "NodeIDMismatch", has: []string{"server 0's backup", bootstrap}},
		{name: "NotAServer", exit: 3, out: line(restorewire.NotAServer), reason: "NotAServer", has: []string{"gateway or a worker", bootstrap}},
		{name: "BackupTooNew", exit: 3, out: line(restorewire.BackupTooNew), reason: "BackupTooNew", has: []string{"spec.version", bootstrap}},
		{name: "NoNodeTLS", exit: 3, out: line(restorewire.NoNodeTLS), reason: "NoNodeTLS", has: []string{"restoreFrom.nodeCertSecret gave the restore none", bootstrap}},
		{name: "NodeTLSMismatch", exit: 3, out: line(restorewire.NodeTLSMismatch), reason: "NodeTLSMismatch", has: []string{"restoreFrom.nodeCertSecret", bootstrap}},
		{name: "LayoutMismatch", exit: 3, out: line(restorewire.Layout), reason: "LayoutMismatch", has: []string{"machine cell's backup", bootstrap}},
		{name: "WALDirUnusable", exit: 3, out: line(restorewire.WALDirUnusable), reason: "WALDirUnusable", has: []string{"Raft log volume", logVolume}},
		{name: "WALDirNotEmpty", exit: 3, out: line(restorewire.WALDirNotEmpty), reason: "WALDirNotEmpty", has: []string{"files this restore did not write", logVolume}},
		{name: "ArchiveChanged", exit: 3, out: line(restorewire.ArchiveChanged), reason: "ArchiveChanged", has: []string{"used another backup", startOver}},
		{name: "NoSpace", exit: 3, out: line(restorewire.NoSpace), reason: "NoSpace", has: []string{"servers.storage.size", bootstrap}},
		{name: "NoAdvertise", exit: 3, out: line(restorewire.NoAdvertise), reason: "NoAdvertise", has: []string{"no --advertise", "a bug", bootstrap}},
		{name: "CopyNotPrivate", exit: 3, out: line(restorewire.CopyNotPrivate), reason: "CopyNotPrivate", has: []string{"POSIX owners and modes", "block storage class", bootstrap}},
		// A newer sandboxd: still a refusal, its code shown as it came.
		{name: "a code this operator does not know", exit: 3, out: line("DiskOnFire"), reason: ReasonUnknownRefusal,
			has: []string{"code DiskOnFire", "does not know", "the why from sandboxd", bootstrap}},
		{name: "a refusal line, but not exit 3", exit: 1, out: line(restorewire.BadArchive), notRefusal: true},
		{name: "exit 3 with no refusal line", exit: 3, out: "sandboxd restore: open /restore/x: no such file\n", notRefusal: true},
		{name: "killed", exit: 137, notRefusal: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reason, msg, refused := restoreRefusal(tc.exit, tc.out)
			if refused == tc.notRefusal {
				t.Fatalf("refused = %v (%q, %q)", refused, reason, msg)
			}
			if tc.notRefusal {
				return
			}
			if reason != tc.reason {
				t.Errorf("reason = %q, want %q", reason, tc.reason)
			}
			for _, w := range append(tc.has, "the why from sandboxd") {
				if !strings.Contains(msg, w) {
					t.Errorf("message %q has no %q", msg, w)
				}
			}
		})
	}
}

// sandboxd's own words are capped in the status, at a rune boundary.
func TestRestoreRefusalClipsTheWhy(t *testing.T) {
	why := strings.Repeat("é", maxRefusalWhy) // two bytes each
	_, msg, refused := restoreRefusal(3, restorewire.Line(restorewire.BadArchive, why))
	if !refused || strings.Contains(msg, why) || !strings.Contains(msg, strings.Repeat("é", maxRefusalWhy/2)+"…") {
		t.Fatalf("message not clipped at %d bytes: %d bytes", maxRefusalWhy, len(msg))
	}
	if got := clip("abc", 3); got != "abc" {
		t.Fatalf("clip = %q", got)
	}
}

func restoreCluster() *v1.AerolCluster {
	c := testCluster()
	c.Spec.Servers.RestoreFrom = &v1.RestoreSpec{
		ID: "r1", File: "backups/server-0.tar.gz", SHA256: strings.Repeat("ab", 32), ClusterID: "sha256:" + strings.Repeat("0", 64),
		Volume: v1.RawVolume(corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "backup", ReadOnly: true}}),
	}
	return c
}

func TestRefuseRestore(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(c *v1.AerolCluster)
		want string
	}{
		{"remote", func(c *v1.AerolCluster) {
			rf := c.Spec.Servers.RestoreFrom
			*c = *remoteCluster()
			c.Spec.Servers.RestoreFrom = rf
		}, "a remote cell's servers run elsewhere"},
		{"a cell already started", func(c *v1.AerolCluster) {
			meta.SetStatusCondition(&c.Status.Conditions, metav1.Condition{Type: CondBootstrapped, Status: metav1.ConditionTrue, Reason: "FirstServerUp"})
		}, "had started before the field was set"},
		{"another restore ran here", func(c *v1.AerolCluster) {
			c.Status.Restore = &v1.RestoreStatus{ID: "r0", Phase: v1.RestorePhaseDone}
		}, "restoreFrom.id is r1, but restore r0 ran here"},
		{"an absolute file", func(c *v1.AerolCluster) { c.Spec.Servers.RestoreFrom.File = "/etc/passwd" }, "plain path inside the volume"},
		{"a file out of the volume", func(c *v1.AerolCluster) { c.Spec.Servers.RestoreFrom.File = "../x.tar.gz" }, "plain path inside the volume"},
		{"a file with ..", func(c *v1.AerolCluster) { c.Spec.Servers.RestoreFrom.File = "a/../../x" }, "plain path inside the volume"},
		{"a file with .", func(c *v1.AerolCluster) { c.Spec.Servers.RestoreFrom.File = "./x" }, "plain path inside the volume"},
		{"no file", func(c *v1.AerolCluster) { c.Spec.Servers.RestoreFrom.File = "" }, "plain path inside the volume"},
		{"a short sha256", func(c *v1.AerolCluster) { c.Spec.Servers.RestoreFrom.SHA256 = "abc" }, "64 hex characters"},
		{"a cluster ID with no prefix", func(c *v1.AerolCluster) { c.Spec.Servers.RestoreFrom.ClusterID = strings.Repeat("0", 64) }, "clusterID must be sha256:"},
		{"an external CA without the Secret", func(c *v1.AerolCluster) {
			c.Spec.Security.ExternalCA = &v1.ExternalCASpec{IssuerRef: v1.IssuerRef{Kind: "ClusterIssuer", Name: "bank-ca"}}
		}, "nodeCertSecret is required with security.externalCA"},
		{"the Secret without an external CA", func(c *v1.AerolCluster) { c.Spec.Servers.RestoreFrom.NodeCertSecret = "s0" }, "only for security.externalCA"},
		{"no volume source", func(c *v1.AerolCluster) { c.Spec.Servers.RestoreFrom.Volume = v1.RawVolume(corev1.VolumeSource{}) }, "names 0 volume sources"},
		{"two volume sources", func(c *v1.AerolCluster) {
			c.Spec.Servers.RestoreFrom.Volume = v1.RawVolume(corev1.VolumeSource{
				PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "backup"}, EmptyDir: &corev1.EmptyDirVolumeSource{}})
		}, "names 2 volume sources"},
		// The CRD keeps no schema for the volume: an object the restore
		// pod could not take is stored, and refused here (#2833).
		{"a volume that is not a volume source", func(c *v1.AerolCluster) {
			c.Spec.Servers.RestoreFrom.Volume = runtime.RawExtension{Raw: []byte(`{"secret":{"secretName":"b","defaultMode":"0644"}}`)}
		}, "servers.restoreFrom.volume is not a volume source a pod takes"},
	} {
		c := restoreCluster()
		tc.edit(c)
		if got := refuseSpec(c); !strings.Contains(got, tc.want) {
			t.Errorf("%s: refuseSpec = %q, want %q", tc.name, got, tc.want)
		}
	}
	for _, c := range []*v1.AerolCluster{restoreCluster(), testCluster(), func() *v1.AerolCluster {
		// Its own restore, done: the cell runs on.
		c := restoreCluster()
		c.Status.Restore = &v1.RestoreStatus{ID: "r1", Phase: v1.RestorePhaseDone}
		meta.SetStatusCondition(&c.Status.Conditions, metav1.Condition{Type: CondBootstrapped, Status: metav1.ConditionTrue, Reason: "Restored"})
		return c
	}()} {
		if got := refuseSpec(c); got != "" {
			t.Errorf("a good spec is refused: %s", got)
		}
	}
}

// The restore holds every server until it fills server 0's disk, and for
// good once it failed; built-in CA mode has nothing to check first.
func TestRestoreHoldsTheServers(t *testing.T) {
	r, _, cl := clusterRig(t, restoreCluster())
	start := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	r.Now = fixedClock(start)
	c := reconcileCluster(t, r)
	if st := c.Status.Restore; st == nil || st.ID != "r1" || st.Phase != v1.RestorePhaseRestoring || !st.StartedAt.Time.Equal(start) {
		t.Fatalf("status.restore = %+v", st)
	}
	if cond := meta.FindStatusCondition(c.Status.Conditions, CondRestore); cond == nil || cond.Status != metav1.ConditionUnknown || cond.Reason != ReasonRestoring {
		t.Fatalf("condition = %+v", cond)
	}
	if got := drain(r); len(got) != 1 || !strings.HasPrefix(got[0], "Normal RestoreStarted restore r1: server 0 from backups/server-0.tar.gz") {
		t.Fatalf("events = %q", got)
	}
	if n := nodesByRole(t, cl); len(n) != 0 {
		t.Fatalf("nodes made while restoring: %v", n)
	}
	// Each pass holds; StartedAt and the event are once.
	r.Now = fixedClock(start.Add(time.Hour))
	c = reconcileCluster(t, r)
	if n := nodesByRole(t, cl); len(n) != 0 || !c.Status.Restore.StartedAt.Time.Equal(start) || len(drain(r)) != 0 {
		t.Fatalf("second pass: nodes %v, restore %+v", n, c.Status.Restore)
	}

	c.Status.Restore.Phase = v1.RestorePhaseFailed
	if err := cl.Status().Update(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	reconcileCluster(t, r)
	if n := nodesByRole(t, cl); len(n) != 0 {
		t.Fatalf("nodes made after a failed restore: %v", n)
	}

	// Past the restore pod, server 0 is made as usual.
	c = reconcileCluster(t, r)
	c.Status.Restore.Phase = v1.RestorePhaseSecretWritten
	if err := cl.Status().Update(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	reconcileCluster(t, r)
	if n := nodesByRole(t, cl); len(n[v1.RoleServer]) != 1 {
		t.Fatalf("servers = %v", n)
	}
}

func drain(r *ClusterReconciler) []string {
	var out []string
	events := r.Recorder.(*record.FakeRecorder).Events
	for {
		select {
		case e := <-events:
			out = append(out, e)
		default:
			return out
		}
	}
}

// certKit is a cell's CA and the certificates the restore's checks read.
type certKit struct {
	t      *testing.T
	ca     *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caPEM  []byte
	hash   string
	server string
}

func newCertKit(t *testing.T) *certKit {
	ca, key, caPEM, hash := testCAWithKey(t)
	return &certKit{t: t, ca: ca, caKey: key, caPEM: caPEM, hash: hash, server: ServerName("prod", 0)}
}

// leaf is a node certificate for node, signed by signer, and its key.
func (k *certKit) leaf(node string, signer *x509.Certificate, signerKey *ecdsa.PrivateKey) (certPEM, keyPEM []byte) {
	k.t.Helper()
	return k.leafOn(elliptic.P256(), node, signer, signerKey)
}

// leafOn is leaf on a key of curve.
func (k *certKit) leafOn(curve elliptic.Curve, node string, signer *x509.Certificate, signerKey *ecdsa.PrivateKey) (certPEM, keyPEM []byte) {
	k.t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		k.t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: node},
		URIs:     []*url.URL{{Scheme: "node", Opaque: node}, {Scheme: "aerolvm-role", Opaque: "server"}},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		// Expired: the key is what the cell knows, not the dates.
		NotBefore: time.Now().Add(-72 * time.Hour), NotAfter: time.Now().Add(-48 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		k.t.Fatal(err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		k.t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
}

// intermediate is a CA under k's, as a bank's issuing CA is.
func (k *certKit) intermediate() (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	k.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		k.t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(5), Subject: pkix.Name{CommonName: "issuing CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, k.ca, &key.PublicKey, k.caKey)
	if err != nil {
		k.t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// rsaLeaf is leaf on an RSA key, which server 0's Certificate never asks
// for.
func (k *certKit) rsaLeaf(node string) (certPEM, keyPEM []byte) {
	k.t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		k.t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(8), URIs: []*url.URL{{Scheme: "node", Opaque: node}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, k.ca, &key.PublicKey, k.caKey)
	if err != nil {
		k.t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
}

// with2 is data with two keys replaced.
func with2(data map[string][]byte, k1 string, v1 []byte, k2 string, v2 []byte) map[string][]byte {
	out := map[string][]byte{k1: v1, k2: v2}
	for k, v := range data {
		if _, ok := out[k]; !ok {
			out[k] = v
		}
	}
	return out
}

func (k *certKit) secret(data map[string][]byte) *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "server-0-tls", Namespace: testNS}, Data: data}
}

func externalRestoreCluster(clusterID string) *v1.AerolCluster {
	c := restoreCluster()
	c.Spec.Security.ExternalCA = &v1.ExternalCASpec{IssuerRef: v1.IssuerRef{Kind: "ClusterIssuer", Name: "bank-ca"}}
	c.Spec.Servers.RestoreFrom.NodeCertSecret = "server-0-tls"
	c.Spec.Servers.RestoreFrom.ClusterID = clusterID
	return c
}

// External CA (G2): server 0's certificate Secret is checked before
// anything is written; a bad one fails the restore with no server made,
// and a missing one is waited for.
func TestRestoreChecksTheNodeCert(t *testing.T) {
	k := newCertKit(t)
	certPEM, keyPEM := k.leaf(k.server, k.ca, k.caKey)
	other := newCertKit(t)
	otherCert, otherKey := other.leaf(k.server, other.ca, other.caKey)
	_, wrongKey := k.leaf(k.server, k.ca, k.caKey)
	gwCert, gwKey := k.leaf("prod-gateway-0", k.ca, k.caKey)
	mid, midKey, midPEM := k.intermediate()
	viaMid, viaMidKey := k.leaf(k.server, mid, midKey)
	rsaCert, rsaKey := k.rsaLeaf(k.server)
	p384Cert, p384Key := k.leafOn(elliptic.P384(), k.server, k.ca, k.caKey)
	good := map[string][]byte{"ca.crt": k.caPEM, "tls.crt": certPEM, "tls.key": keyPEM}
	with := func(key string, v []byte) map[string][]byte {
		d := map[string][]byte{}
		for k, b := range good {
			d[k] = b
		}
		if v == nil {
			delete(d, key)
		} else {
			d[key] = v
		}
		return d
	}
	for _, tc := range []struct {
		name   string
		secret *corev1.Secret
		id     string // restoreFrom.clusterID; k's own when empty
		phase  string
		reason string
		event  string
		msg    string // a part of the condition's message, when set
	}{
		{name: "good", secret: k.secret(good), phase: v1.RestorePhaseRestoring, reason: ReasonRestoring, event: "Normal RestoreStarted"},
		{name: "a CA bundle after the CA", secret: k.secret(with("ca.crt", append(append([]byte{}, k.caPEM...), other.caPEM...))), phase: v1.RestorePhaseRestoring, reason: ReasonRestoring},
		{name: "a chain in tls.crt", secret: k.secret(with("tls.crt", append(append([]byte{}, certPEM...), k.caPEM...))), phase: v1.RestorePhaseRestoring, reason: ReasonRestoring},
		{name: "through an issuing CA", secret: k.secret(map[string][]byte{"ca.crt": k.caPEM, "tls.crt": append(append([]byte{}, viaMid...), midPEM...), "tls.key": viaMidKey}),
			phase: v1.RestorePhaseRestoring, reason: ReasonRestoring},
		{name: "an issuing CA missing", secret: k.secret(map[string][]byte{"ca.crt": k.caPEM, "tls.crt": viaMid, "tls.key": viaMidKey}),
			phase: v1.RestorePhaseFailed, reason: ReasonNodeCertInvalid},
		// The cell's CA is ca.crt's first: another root in the bundle
		// does not make a certificate the cell's.
		{name: "signed by the bundle's second CA", secret: k.secret(map[string][]byte{"ca.crt": append(append([]byte{}, k.caPEM...), other.caPEM...), "tls.crt": otherCert, "tls.key": otherKey}),
			phase: v1.RestorePhaseFailed, reason: ReasonNodeCertInvalid},
		{name: "an RSA key", secret: k.secret(with2(good, "tls.crt", rsaCert, "tls.key", rsaKey)), phase: v1.RestorePhaseFailed, reason: ReasonNodeCertInvalid},
		// Valid in every other way: only the curve is wrong.
		{name: "a P-384 key", secret: k.secret(with2(good, "tls.crt", p384Cert, "tls.key", p384Key)), phase: v1.RestorePhaseFailed, reason: ReasonNodeCertInvalid, msg: "not ECDSA P-256"},
		// Another node's certificate on its own key, signed by the cell's
		// CA: only the node is wrong.
		{name: "another node's certificate and key", secret: k.secret(with2(good, "tls.crt", gwCert, "tls.key", gwKey)), phase: v1.RestorePhaseFailed, reason: ReasonNodeCertInvalid, msg: "is not prod-server-0's"},
		{name: "not there yet", reason: ReasonWaitingForInput},
		{name: "another cell's CA", secret: k.secret(good), id: other.hash, phase: v1.RestorePhaseFailed, reason: restorewire.ClusterID, event: "Warning RestoreClusterIDMismatch ClusterIDMismatch: "},
		{name: "no ca.crt", secret: k.secret(with("ca.crt", nil)), phase: v1.RestorePhaseFailed, reason: ReasonNodeCertInvalid, event: "Warning RestoreRefused NodeCertInvalid: "},
		{name: "no tls.key", secret: k.secret(with("tls.key", nil)), phase: v1.RestorePhaseFailed, reason: ReasonNodeCertInvalid},
		{name: "ca.crt not a certificate", secret: k.secret(with("ca.crt", []byte("junk"))), phase: v1.RestorePhaseFailed, reason: ReasonNodeCertInvalid},
		{name: "tls.crt not a certificate", secret: k.secret(with("tls.crt", []byte("junk"))), phase: v1.RestorePhaseFailed, reason: ReasonNodeCertInvalid},
		{name: "a gateway's certificate", secret: k.secret(with("tls.crt", gwCert)), phase: v1.RestorePhaseFailed, reason: ReasonNodeCertInvalid},
		{name: "signed by another CA", secret: k.secret(with("tls.crt", otherCert)), phase: v1.RestorePhaseFailed, reason: ReasonNodeCertInvalid},
		{name: "another key", secret: k.secret(with("tls.key", wrongKey)), phase: v1.RestorePhaseFailed, reason: ReasonNodeCertInvalid},
		{name: "a key that is not PEM", secret: k.secret(with("tls.key", []byte("junk"))), phase: v1.RestorePhaseFailed, reason: ReasonNodeCertInvalid},
		{name: "the other cell's key", secret: k.secret(with("tls.key", otherKey)), phase: v1.RestorePhaseFailed, reason: ReasonNodeCertInvalid},
		{name: "the gateway's key", secret: k.secret(with("tls.key", gwKey)), phase: v1.RestorePhaseFailed, reason: ReasonNodeCertInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := tc.id
			if id == "" {
				id = k.hash
			}
			c := externalRestoreCluster(id)
			var objs []client.Object
			if tc.secret != nil {
				objs = append(objs, tc.secret)
			}
			r, _, cl := clusterRig(t, c, objs...)
			c = reconcileCluster(t, r)
			cond := meta.FindStatusCondition(c.Status.Conditions, CondRestore)
			if cond == nil || cond.Reason != tc.reason || !strings.Contains(cond.Message, tc.msg) {
				t.Fatalf("condition = %+v, want reason %s saying %q", cond, tc.reason, tc.msg)
			}
			if tc.phase == "" {
				if c.Status.Restore != nil || cond.Status != metav1.ConditionUnknown {
					t.Fatalf("waiting: restore %+v, condition %+v", c.Status.Restore, cond)
				}
			} else if c.Status.Restore == nil || c.Status.Restore.Phase != tc.phase {
				t.Fatalf("restore = %+v, want phase %s", c.Status.Restore, tc.phase)
			}
			if tc.phase == v1.RestorePhaseFailed {
				st := c.Status.Restore
				if cond.Status != metav1.ConditionFalse || st.Reason != tc.reason || st.Message != cond.Message || st.FinishedAt == nil {
					t.Fatalf("failed: restore %+v, condition %+v", st, cond)
				}
				if strings.Contains(cond.Message, "PRIVATE KEY") || strings.Contains(cond.Message, string(keyPEM)) {
					t.Fatalf("a key in the message: %s", cond.Message)
				}
			}
			events := drain(r)
			if tc.event != "" && (len(events) != 1 || !strings.HasPrefix(events[0], tc.event)) {
				t.Fatalf("events = %q, want %q", events, tc.event)
			}
			if n := nodesByRole(t, cl); len(n) != 0 {
				t.Fatalf("nodes made: %v", n)
			}
		})
	}
}

func TestKeyMatches(t *testing.T) {
	k := newCertKit(t)
	certPEM, _ := k.leaf(k.server, k.ca, k.caKey)
	cert := certsOf(certPEM)[0]
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecDER, _ := x509.MarshalECPrivateKey(ecKey)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		pem  []byte
	}{
		{"EC", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER})},
		{"RSA", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)})},
		{"bad EC", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte("x")})},
		{"bad PKCS8", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")})},
	} {
		if keyMatches(tc.pem, cert) {
			t.Errorf("%s: another key matches", tc.name)
		}
	}
	// The same keys do match their own certificates.
	for _, key := range []any{ecKey, rsaKey} {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(9), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
		pub := key.(interface{ Public() crypto.PublicKey }).Public()
		der, err := x509.CreateCertificate(rand.Reader, tmpl, k.ca, pub, k.caKey)
		if err != nil {
			t.Fatal(err)
		}
		own, _ := x509.ParseCertificate(der)
		var p []byte
		switch key := key.(type) {
		case *ecdsa.PrivateKey:
			p = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: must(x509.MarshalECPrivateKey(key))})
		case *rsa.PrivateKey:
			p = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
		}
		if !keyMatches(p, own) {
			t.Errorf("%T does not match its own certificate", key)
		}
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestVolumeSources(t *testing.T) {
	for _, tc := range []struct {
		v    corev1.VolumeSource
		want int
	}{
		{corev1.VolumeSource{}, 0},
		{corev1.VolumeSource{CSI: &corev1.CSIVolumeSource{Driver: "s3.csi.aws.com"}}, 1},
		{corev1.VolumeSource{CSI: &corev1.CSIVolumeSource{}, NFS: &corev1.NFSVolumeSource{}}, 2},
	} {
		if got := volumeSources(tc.v); got != tc.want {
			t.Errorf("%+v: %d sources, want %d", tc.v, got, tc.want)
		}
	}
}
