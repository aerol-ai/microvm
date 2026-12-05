package agenttoolstest

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"net/http"
	"testing"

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
// the sealed profile and open env sealed to k, for the caller owner.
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
