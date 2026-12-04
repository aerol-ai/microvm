package nsm

import (
	"bytes"
	"testing"
)

// The request is the init's (cmd/aerolvm-guest-init protocol_test.go
// TestAttestationRequest has the same vectors), byte for byte.
func TestAttestationRequest(t *testing.T) {
	head := []byte("\xA1\x6BAttestation\xA3\x69user_data\xF6\x65nonce")
	long := bytes.Repeat([]byte{7}, 300)
	for _, tc := range []struct {
		name       string
		nonce, pub []byte
		want       []byte
	}{
		{"no nonce or key", nil, nil, append(append(head, 0xF6), "\x6Apublic_key\xF6"...)},
		// The bytes the SP-B spike's nsm-attest sent, which /dev/nsm
		// answered with a document that checked to AWS's root.
		{"a short nonce", []byte("spb-nonce"), nil, append(append(head, 0x49), "spb-nonce\x6Apublic_key\xF6"...)},
		{"24 bytes", bytes.Repeat([]byte{1}, 24), nil, append(append(append(head, 0x58, 24), bytes.Repeat([]byte{1}, 24)...), "\x6Apublic_key\xF6"...)},
		{"300 bytes", long, nil, append(append(append(head, 0x59, 0x01, 0x2C), long...), "\x6Apublic_key\xF6"...)},
		{"a key", nil, []byte{1, 2, 3}, append(append(head, 0xF6), "\x6Apublic_key\x43\x01\x02\x03"...)},
	} {
		if got := AttestationRequest(tc.nonce, tc.pub); !bytes.Equal(got, tc.want) {
			t.Errorf("%s:\n got % x\nwant % x", tc.name, got, tc.want)
		}
	}
}
