package fleetticket

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/aerol-ai/microvm/pkg/signing"
)

// ParseKey reads a region key: base64 of a PKIX DER Ed25519 public key,
// which is what AWS KMS GetPublicKey returns for an ECC_NIST_EDWARDS25519
// key. Any other key type is refused: the plan's tickets are Ed25519
// (ER9). sandboxd reads SB_FLEET_TICKET_KEY with it (internal/config
// fleet_ticket.go), and the Kubernetes operator checks an AerolCluster's
// key with it before it sets one, so a key one takes the other takes.
func ParseKey(raw string) (ed25519.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil, errors.New("not base64 (give the key as AWS KMS GetPublicKey returns it: base64 of the DER)")
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, errors.New("not a public key in DER (give the key as AWS KMS GetPublicKey returns it)")
	}
	key, ok := pub.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("a %T key; fleet tickets need an Ed25519 key (KMS key spec ECC_NIST_EDWARDS25519)", pub)
	}
	// The checker's own key check: a point of small order would let a
	// signature verify without the private key.
	if _, err := signing.NewKeySet(key); err != nil {
		return nil, err
	}
	return key, nil
}
