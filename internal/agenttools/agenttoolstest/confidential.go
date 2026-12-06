package agenttoolstest

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/envbox"
	"github.com/aerol-ai/microvm/pkg/models"
)

// EnvKeyARN is the ARN EnvKey.Info names: a placeholder, never a real key.
const EnvKeyARN = "arn:aws:kms:us-east-1:000000000000:key/test-env-key"

// EnvKey stands in for the customer's KMS env key: a P-256 key pair. The
// fake names its public half on GET /v1/confidential (Info), and Open
// plays the guest, so a test can see which env a client sealed, to which
// key, without any KMS.
type EnvKey struct {
	private *ecdh.PrivateKey
	// PublicKey is the SubjectPublicKeyInfo DER, as KMS GetPublicKey
	// returns it.
	PublicKey []byte
}

// NewEnvKey makes a fresh env key.
func NewEnvKey(t testing.TB) *EnvKey {
	t.Helper()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(k.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return &EnvKey{private: k, PublicKey: der}
}

// Info is GET /v1/confidential's answer for a deployment whose nodes run
// the sealed profile and open env sealed to k, for the caller owner. Only
// a node with KMS opens a sealed env: set Server.ConfidentialKMS too.
func (k *EnvKey) Info(owner string) *models.ConfidentialInfo {
	info := models.NewConfidentialInfo([]string{confidential.ProfileSealed})
	info.Owner = owner
	info.EnvKey = &models.ConfidentialEnvKey{KeyARN: EnvKeyARN, PublicKey: k.PublicKey, Alg: envbox.Version}
	return &info
}

// Open opens a box sealed to k, as the guest does with the secret KMS
// derives for it.
func (k *EnvKey) Open(box []byte) (envbox.Header, map[string]string, error) {
	h, err := envbox.ParseHeader(box)
	if err != nil {
		return envbox.Header{}, nil, err
	}
	eph, err := envbox.ParsePublicKey(h.EphemeralKey)
	if err != nil {
		return envbox.Header{}, nil, err
	}
	z, err := k.private.ECDH(eph)
	if err != nil {
		return envbox.Header{}, nil, err
	}
	return envbox.Open(box, z)
}

func (s *Server) confidentialInfo(w http.ResponseWriter) {
	s.mu.Lock()
	info := s.Confidential
	s.mu.Unlock()
	if info == nil {
		writeErr(w, http.StatusNotFound, "no route")
		return
	}
	writeJSON(w, http.StatusOK, info)
}

// confidentialRowLocked is Sandbox.Confidential for a create's field, as
// sandboxd stores it: the profile it runs (the deployment's first when the
// create named none), and the sealed env's digest, never the env.
func (s *Server) confidentialRowLocked(req *models.ConfidentialRequest) *models.SandboxConfidential {
	if req == nil {
		return nil
	}
	row := &models.SandboxConfidential{Profile: req.Profile}
	if row.Profile == "" {
		row.Profile = confidential.ProfileSealed
		if s.Confidential != nil && len(s.Confidential.Profiles) > 0 {
			row.Profile = s.Confidential.Profiles[0]
		}
	}
	if len(req.SealedEnv) > 0 {
		row.SealedEnv, row.EnvDigest = true, envbox.Digest(req.SealedEnv)
	}
	return row
}

// KMSKeyARN is the disk key a ConfidentialKMS node names: a placeholder,
// never a real key.
const KMSKeyARN = "arn:aws:kms:us-east-1:000000000000:key/test-disk-key"

// RoleTag and RoleARN are an identity a test can give a confidential
// create on a ConfidentialKMS node: placeholders, in no real account.
const (
	RoleTag = "confidential"
	RoleARN = "arn:aws:iam::000000000000:role/test-confidential"
)

// checkCreateLocked is sandboxd's create-time checks, in its order: the
// confidential field (checkConfidentialLocked), the identity option's own
// rules (service prepareCreateIdentity: 400 for a missing role tag or a
// malformed role; the allow list is not modelled), then, with the
// Confidential knob set, the confidential node's rule for the kind of node
// ConfidentialKMS picks (models.RefuseConfidentialCreate: 409
// confidential_refused for a stop timer without KMS, an identity without
// KMS, no AWS role or an Azure one with KMS).
func (s *Server) checkCreateLocked(req *models.CreateSandboxRequest) error {
	if err := s.checkConfidentialLocked(req); err != nil {
		return err
	}
	if req.Identity != nil {
		idr := cloudidentity.Request(*req.Identity).Normalize()
		if err := idr.Validate(); err != nil {
			return err
		}
		normalized := models.IdentityRequest(idr)
		req.Identity = &normalized
	}
	if req.Confidential == nil || s.Confidential == nil {
		return nil
	}
	return models.RefuseConfidentialCreate(req, s.ConfidentialKMS)
}

// checkConfidentialLocked is sandboxd's check of a create's confidential
// field (service checkConfidentialCreate): first the rules every node
// shares (models.NormalizeConfidentialCreate: 400 for another runtime, an
// image not named by its digest or an unknown profile; 409
// confidential_refused for plain env), then, with the Confidential knob
// set, what the fake's nodes can take. With the knob nil a create that
// passes the shared rules is taken, so tests that do not care need no
// setup.
func (s *Server) checkConfidentialLocked(req *models.CreateSandboxRequest) error {
	if err := models.NormalizeConfidentialCreate(req); err != nil || req.Confidential == nil || s.Confidential == nil {
		return err
	}
	info, profile := s.Confidential, req.Confidential.Profile
	if fits := len(info.Profiles) > 0 && (profile == "" || slices.Contains(info.Profiles, profile)); !fits {
		return models.ConfidentialUnavailableError(profile, len(info.Profiles) > 0)
	}
	if !req.SealedEnvPlacement() {
		return nil
	}
	kmsKeyARN, envKeyARN := "", ""
	if s.ConfidentialKMS {
		kmsKeyARN = KMSKeyARN
	}
	if info.EnvKey != nil {
		envKeyARN = info.EnvKey.KeyARN
	}
	switch {
	case !confidential.OpensSealedEnv(kmsKeyARN, envKeyARN, profile):
		return models.SealedEnvUnavailableError()
	case req.SealedEnvKeyARN() != envKeyARN:
		return models.SealedEnvKeyUnavailableError()
	}
	return models.CheckSealedEnvOwner(req, info.Owner)
}

// confidentialRefusal is the status and body sandboxd answers a refused
// confidential create with (apihttp's classification).
func confidentialRefusal(err error) (int, models.ErrorResponse) {
	switch {
	case errors.Is(err, models.ErrConfidentialRefused):
		return http.StatusConflict, models.ErrorResponse{Code: models.ErrorCodeConfidentialRefused, Error: err.Error()}
	case errors.Is(err, models.ErrConfidentialUnavailable):
		return http.StatusConflict, models.ErrorResponse{Code: models.ErrorCodeConfidentialUnavailable, Error: err.Error()}
	}
	return http.StatusBadRequest, models.ErrorResponse{Error: err.Error()}
}
