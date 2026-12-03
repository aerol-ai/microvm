package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"testing"
)

// The pinned roots are exactly Amazon Trust Services' four and Starfield
// Services Root CA G2, by the SHA-256 fingerprints amazontrust.com
// publishes. A change here changes the release's PCRs: it must be one of
// these, on purpose.
func TestAWSRoots(t *testing.T) {
	want := map[string]string{
		"Amazon Root CA 1": "8ecde6884f3d87b1125ba31ac3fcb13d7016de7f57cc904fe1cb97c6ae98196e",
		"Amazon Root CA 2": "1ba5b2aa8c65401a82960118f80bec4f62304d83cec4713a19c39c011ea46db4",
		"Amazon Root CA 3": "18ce6cfe7bf14e60b2e347b8dfe868cb31d02ebb3ada271569f50343b46db3a4",
		"Amazon Root CA 4": "e35d28419ed02025cfa69038cd623962458da5c695fbdea3c22b0bfb25897092",
		"Starfield Services Root Certificate Authority - G2": "568d6905a2c88708a4b3025190edcfedb1974a606a13c6e5290fcb2ae63edab5",
	}
	rest := []byte(awsRootsPEM)
	got := map[string]string{}
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if !cert.IsCA {
			t.Errorf("%s is not a CA", cert.Subject.CommonName)
		}
		sum := sha256.Sum256(block.Bytes)
		got[cert.Subject.CommonName] = hex.EncodeToString(sum[:])
	}
	if len(got) != len(want) {
		t.Fatalf("%d roots, want %d: %v", len(got), len(want), got)
	}
	for cn, fp := range want {
		if got[cn] != fp {
			t.Errorf("%s: %s, want %s", cn, got[cn], fp)
		}
	}
}
