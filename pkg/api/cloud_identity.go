package api

import (
	"errors"
	"net/http"

	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
)

// The issuer's public documents (plans/sandbox-cloud-identity.md D1.1,
// security point 4). Both are on the public route allowlist
// (route_registry_test.go): AWS, GCP and Azure fetch them anonymously over
// HTTPS. They are read-only and hold public keys only; with
// SB_IDENTITY_ISSUER_URL unset they 404, so a deployment that is not an
// issuer looks like one that never heard of OIDC.

// identityDocumentMaxAge lets clouds and proxies cache the documents for
// five minutes. That is safe for the old key: a rotated-out key stays in
// the JWKS for two hours (cloudidentity.RetiredKeyPublishedFor), past the
// end of every token it signed. It is not safe for the new key: a key
// change (KeySet.Rotate: a rotation, the switch to server signing, a lost
// seed) makes a key that signs at once. Only the node that rotated drops
// its copy of the key set then; every other node serves the JWKS from the
// set it read last, which it re-reads every 30 s (the service's
// identitySignerTTL). So a cache can take a JWKS without the new key up to
// 30 s after the change and keep it 300 s more: about 330 s in all, in
// which a cloud that checks a new token against that copy refuses it.
// Publishing the next key before it signs would close the gap (TODOS.md
// "Publish the next identity key before it signs").
const identityDocumentMaxAge = "public, max-age=300"

func (s *Server) handleIdentityDiscovery(w http.ResponseWriter, _ *http.Request) {
	doc, err := s.service.IdentityDiscovery()
	if err != nil {
		writeIdentityDocumentError(w, err)
		return
	}
	writeIdentityDocument(w, doc)
}

func (s *Server) handleIdentityJWKS(w http.ResponseWriter, r *http.Request) {
	if !s.service.IdentityEnabled() {
		writeIdentityDocumentError(w, service.ErrIdentityDisabled)
		return
	}
	doc, err := s.service.IdentityJWKS(r.Context())
	if err != nil {
		// The cause (no leader, an unreachable store) is for the log; the
		// public answer never says more than "try again". A remote cell's
		// node that is not the issuer has nothing to log.
		if !errors.Is(err, service.ErrIdentityAtGateways) {
			s.logger.Warn("identity: JWKS unavailable", "error", err)
		}
		writeIdentityDocumentError(w, err)
		return
	}
	writeIdentityDocument(w, doc)
}

func writeIdentityDocument(w http.ResponseWriter, doc []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", identityDocumentMaxAge)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(doc)
}

// writeIdentityDocumentError answers 404 on a node that is not the issuer:
// identity off, or a remote cell's node other than a signer gateway (the
// issuer URL is the gateways'). Anything else is 503, to try again.
func writeIdentityDocumentError(w http.ResponseWriter, err error) {
	if errors.Is(err, service.ErrIdentityDisabled) || errors.Is(err, service.ErrIdentityAtGateways) {
		apihttp.WriteError(w, http.StatusNotFound, "not found")
		return
	}
	w.Header().Set("Retry-After", "5")
	apihttp.WriteError(w, http.StatusServiceUnavailable, "identity keys are unavailable; retry shortly")
}
