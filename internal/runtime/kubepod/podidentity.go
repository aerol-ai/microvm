package kubepod

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/aerol-ai/microvm/internal/podtrust"
)

// How the worker knows it reached its own pod (plans/security-gaps-m1-m4.md
// M4 PR 4, review of #1489). toolboxd's TLS key is made in the pod and no CA
// signs it, so the key alone proves nothing. The pod proves who it is with
// a service-account token the kubelet projects into it: short-lived, bound
// to the pod, for audience podtrust.TokenAudience, and never stored in
// etcd. toolboxd sends it only to its worker, over the mTLS listener that
// checked the worker's certificate. On that same connection, before it
// sends anything secret, the worker checks the token: signature, issuer,
// audience, expiry, and that it names the namespace, pod name and pod UID
// of the pod this worker made. Then it pins that connection's key
// (podlink.go).
//
// The check uses the cluster's own service-account signing keys, read from
// the API server: the issuer from its OIDC discovery document and the keys
// from /openid/v1/jwks. That needs only the read access Kubernetes gives
// every service account by default (ClusterRole
// system:service-account-issuer-discovery), not TokenReview, which is a
// cluster-wide right the plan does not give the worker.

const (
	discoveryPath = "/.well-known/openid-configuration"
	jwksPath      = "/openid/v1/jwks"
)

// ErrNotThisPod is a pod proof that does not hold: a bad or expired token,
// or one for another pod.
var ErrNotThisPod = errors.New("kubepod: the pod's identity token does not prove it is the pod this worker made")

// tokenVerifier checks pod tokens. Its keys are set up on first use, not
// at boot (the lazy-bootstrap pattern: an atomic flag read without the
// lock, a mutex so one caller sets up); a failed setup is not remembered,
// so the next call tries again.
type tokenVerifier struct {
	client *Client
	now    func() time.Time

	ready    atomic.Bool
	mu       sync.Mutex
	verifier *oidc.IDTokenVerifier
}

func newTokenVerifier(client *Client) *tokenVerifier {
	return &tokenVerifier{client: client, now: time.Now}
}

func (v *tokenVerifier) ensure(ctx context.Context) (*oidc.IDTokenVerifier, error) {
	if v.ready.Load() {
		return v.verifier, nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.ready.Load() {
		return v.verifier, nil
	}
	var doc struct {
		Issuer string `json:"issuer"`
	}
	if err := v.client.do(ctx, http.MethodGet, discoveryPath, nil, &doc); err != nil {
		return nil, fmt.Errorf("kubepod: read the cluster's service-account issuer: %w", err)
	}
	if doc.Issuer == "" {
		return nil, errors.New("kubepod: the cluster's discovery document names no issuer")
	}
	// The keys come from the API server itself, wherever the issuer URL
	// points (on EKS, a public OIDC address the worker may not reach).
	// The key set is fetched again when a token names a key it lacks.
	keys := oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), v.client.authedHTTP()), v.client.host+jwksPath)
	v.verifier = oidc.NewVerifier(doc.Issuer, keys, &oidc.Config{
		ClientID:             podtrust.TokenAudience,
		SupportedSigningAlgs: []string{oidc.RS256, oidc.ES256},
		Now:                  v.now,
	})
	v.ready.Store(true)
	return v.verifier, nil
}

// podClaims is the part of a projected token that says which pod holds it.
type podClaims struct {
	Kubernetes struct {
		Namespace string `json:"namespace"`
		Pod       struct {
			Name string `json:"name"`
			UID  string `json:"uid"`
		} `json:"pod"`
	} `json:"kubernetes.io"`
}

// verify checks raw: signed by the cluster's service-account keys, for
// podtrust.TokenAudience, not expired, from the cluster's issuer, and bound
// to the pod namespace/name with uid.
func (v *tokenVerifier) verify(ctx context.Context, raw, namespace, name, uid string) error {
	verifier, err := v.ensure(ctx)
	if err != nil {
		return err
	}
	tok, err := verifier.Verify(ctx, raw)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNotThisPod, err)
	}
	var c podClaims
	if err := tok.Claims(&c); err != nil {
		return fmt.Errorf("%w: claims: %v", ErrNotThisPod, err)
	}
	k := c.Kubernetes
	if k.Namespace != namespace || k.Pod.Name != name || k.Pod.UID != uid || uid == "" {
		return fmt.Errorf("%w: it is for pod %s/%s (uid %q), not %s/%s (uid %q)",
			ErrNotThisPod, k.Namespace, k.Pod.Name, k.Pod.UID, namespace, name, uid)
	}
	return nil
}

// authedHTTP is c's HTTP client with c's bearer token on every request: the
// key set's fetches need it.
func (c *Client) authedHTTP() *http.Client {
	base := c.http.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	return &http.Client{Timeout: callTimeout, Transport: bearerTransport{base: base, token: c.token}}
}

type bearerTransport struct {
	base  http.RoundTripper
	token func() (string, error)
}

func (t bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if t.token == nil {
		return t.base.RoundTrip(r)
	}
	tok, err := t.token()
	if err != nil {
		return nil, fmt.Errorf("kubepod: service account token: %w", err)
	}
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+tok)
	return t.base.RoundTrip(r)
}
