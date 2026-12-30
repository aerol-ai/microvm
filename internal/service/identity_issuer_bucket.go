package service

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
	"github.com/aerol-ai/microvm/internal/gatewaysigner"
	"github.com/aerol-ai/microvm/internal/issuerbucket"
)

// The sandboxes' issuer in an S3 bucket of the customer's own account
// (SB_IDENTITY_ISSUER_BUCKET; the EKS stack's SandboxCloudIdentity): the
// issuer URL is the bucket's address, so nothing serves the documents
// there but S3. A remote cell's signer gateways write the two documents
// to it (internal/issuerbucket) after each signing pass: the same bytes
// they serve at their own routes, from the same read of the Secret. A
// gateway that does not sign now writes nothing, so the bucket keeps the
// last JWKS a gateway wrote rather than an empty one.

// issuerBucketTimeout bounds one pass's S3 calls (two reads, two writes
// at most), so a slow S3 never holds up the next signing pass for long.
const issuerBucketTimeout = 20 * time.Second

// issuerBucketState is a signer gateway's writer of the bucket.
type issuerBucketState struct {
	mu  sync.Mutex
	pub *issuerbucket.Publisher
	// newAPI makes the S3 client on the first pass that writes; nil means
	// issuerbucket.NewS3. Tests replace it.
	newAPI func(ctx context.Context) (issuerbucket.API, error)
	// timeout is a pass's bound; zero means issuerBucketTimeout. Tests
	// shorten it.
	timeout time.Duration
	// lastErr and logged throttle the log of a failing pass.
	lastErr string
	logged  time.Time

	// seen is the key ids of the JWKS S3 held at the publisher's last read
	// or write of it, kept after each pass under seenMu alone: a rotation
	// reads it without waiting for a pass's S3 calls under mu.
	seenMu sync.Mutex
	seen   map[string]bool
}

// issuerBucketHolds reports whether this gateway saw kid in the bucket's
// JWKS: at its last read or write of it, S3 held a JWKS that lists kid.
func (s *Service) issuerBucketHolds(kid string) bool {
	b := &s.gatewaySigning.bucket
	b.seenMu.Lock()
	defer b.seenMu.Unlock()
	return b.seen[kid]
}

// noteIssuerBucketSeenLocked keeps the key ids of the JWKS the publisher
// last saw in S3. Unknown (a failed write) or unreadable keeps none.
func noteIssuerBucketSeenLocked(b *issuerBucketState) {
	seen := map[string]bool{}
	if body, ok := b.pub.Held(issuerbucket.JWKSKey); ok && body != nil {
		var doc struct {
			Keys []struct {
				Kid string `json:"kid"`
			} `json:"keys"`
		}
		if json.Unmarshal(body, &doc) == nil {
			for _, k := range doc.Keys {
				seen[k.Kid] = true
			}
		}
	}
	b.seenMu.Lock()
	b.seen = seen
	b.seenMu.Unlock()
}

// issuerBucketRotationGate is a bucket issuer's rule for the rotate route:
// the next key may sign only once this gateway has seen it in the
// bucket's JWKS. AWS STS reads the keys there alone, so a next key whose
// write S3 has not taken would make every token it signs fail. want is
// the key the rotation replaces (empty: the active one); the answer is
// the active key the rotation must still find, so a Secret another
// gateway changed in between is not rotated past this check. The keys are
// this gateway's last pass's read, at most a pass old; a next key added
// since then is still in its lead, so the rotation refuses it anyway. A
// next key still in its lead is refused here too when the bucket lacks
// it: the answer is 409 either way, and this one names what is missing.
func (s *Service) issuerBucketRotationGate(g *gatewaysigner.Signer, want string) (string, error) {
	keys, err := g.IdentityKeys()
	if err != nil {
		// Not signing, or no keys: the rotation answers that itself.
		return want, nil
	}
	active, _ := keys.Active()
	if want = strings.TrimSpace(want); want != "" && want != active.ID {
		// Rotated already: the rotation answers with the set as it is.
		return want, nil
	}
	next, ok := keys.Pending()
	if !ok || s.issuerBucketHolds(next.ID) {
		// No next key: the rotation adds one and answers 409.
		return active.ID, nil
	}
	return "", fmt.Errorf("%w: key %s is not in the issuer bucket's JWKS yet, so AWS STS would refuse the tokens it signs; rotate again once the gateways have written it there (they try every 30 seconds)",
		cloudidentity.ErrNextKeyNotReady, next.ID)
}

// issuerBucketPass writes the issuer's documents to the bucket, on a
// remote cell's signer gateway whose issuer is a bucket. Anywhere else it
// does nothing, and makes no S3 client.
func (s *Service) issuerBucketPass(ctx context.Context) {
	if s.cfg.IdentityIssuerBucket == "" || !s.IdentityEnabled() || s.identitySignerGateway() == nil {
		return
	}
	discovery, err := s.IdentityDiscovery()
	if err != nil {
		return
	}
	jwks, err := s.gatewayIdentityJWKS()
	if err != nil {
		// Not signing now, or no key yet: the signer's phase says why.
		return
	}
	b := &s.gatewaySigning.bucket
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pub == nil {
		newAPI := b.newAPI
		if newAPI == nil {
			newAPI = func(ctx context.Context) (issuerbucket.API, error) {
				return issuerbucket.NewS3(ctx, s.cfg.IdentityIssuerBucketRegion, s.cfg.IdentityIssuerBucketRole)
			}
		}
		api, err := newAPI(ctx)
		if err != nil {
			s.noteIssuerBucketLocked(b, err)
			return
		}
		b.pub = issuerbucket.NewWithClock(api, s.cfg.IdentityIssuerBucket, s.signingNow)
	}
	timeout := b.timeout
	if timeout == 0 {
		timeout = issuerBucketTimeout
	}
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res, err := b.pub.Publish(pctx, []issuerbucket.Document{
		{Key: issuerbucket.DiscoveryKey, Body: discovery},
		{Key: issuerbucket.JWKSKey, Body: jwks},
	})
	noteIssuerBucketSeenLocked(b)
	if s.logger != nil {
		for _, key := range res.Put {
			if slices.Contains(res.Healed, key) {
				s.logger.Warn("identity issuer: the bucket no longer held the document this gateway wrote; wrote it again",
					"bucket", s.cfg.IdentityIssuerBucket, "key", key)
				continue
			}
			s.logger.Info("identity issuer: wrote the document to the bucket", "bucket", s.cfg.IdentityIssuerBucket, "key", key)
		}
	}
	s.noteIssuerBucketLocked(b, err)
}

// noteIssuerBucketLocked logs a failing pass, on a new error and then
// every gatewaySignerLogEvery: while S3 refuses, every pass fails.
func (s *Service) noteIssuerBucketLocked(b *issuerBucketState, err error) {
	if err == nil {
		b.lastErr = ""
		return
	}
	now := s.signingNow()
	if err.Error() == b.lastErr && now.Sub(b.logged) < gatewaySignerLogEvery {
		return
	}
	b.lastErr, b.logged = err.Error(), now
	if s.logger != nil {
		s.logger.Warn("identity issuer: could not write the issuer's documents to the bucket; AWS STS reads the ones it holds, and a new key is missing from them until this works",
			"bucket", s.cfg.IdentityIssuerBucket, "error", err)
	}
}
