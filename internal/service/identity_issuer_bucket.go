package service

import (
	"context"
	"slices"
	"sync"
	"time"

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
	// lastErr and logged throttle the log of a failing pass.
	lastErr string
	logged  time.Time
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
	pctx, cancel := context.WithTimeout(ctx, issuerBucketTimeout)
	defer cancel()
	res, err := b.pub.Publish(pctx, []issuerbucket.Document{
		{Key: issuerbucket.DiscoveryKey, Body: discovery},
		{Key: issuerbucket.JWKSKey, Body: jwks},
	})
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
