package identitywire

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
)

// A credential renewal (#2300): the enrollment credential asks the cell for
// its own successor. The cell stores no plaintext, yet a retry must get the
// same successor back. So everything about the successor but its secret is
// worked out from the old token, and the secret from the old token's
// secret under a key only the cell's servers hold:
//
//	id      RenewalTokenID(old id): one successor per token, the same on
//	        every server and every retry
//	name    RenewalTokenName(old name, new id): the old name's stem and the
//	        new id, so the two never share a name while both live
//	secret  a MAC of RenewalMessage(old secret, new id, created at) under
//	        the cell's renewal key (pkg/secrets CredentialRenewalMACs);
//	        RenewedAPIToken turns the MAC into the token
//
// The successor's creation time is in the message. A successor an admin
// revoked unused is made again, under the same id, with a new time and so
// a new secret: the revoked secret never works again.

// RenewPath is the route the enrollment credential renews itself on (POST;
// the body is empty, and the answer is models.CreatedAPIToken).
const RenewPath = "/v1/tokens/renew"

// renewalIDLabel separates the id derivation from every other use of
// SHA-256 over a token id.
const renewalIDLabel = "aerolvm-token-renewal-id/v1"

// renewalNameSep joins a renewed token's name stem and its id.
const renewalNameSep = ".r-"

// RenewalChainMax is the most unused successors one revoke ends. A
// successor can renew before its own first use lands, so a revoke follows
// the chain (each link renews the one before it, and none was used yet).
// The bound keeps one apply small, and the Raft FSM and the store must
// agree on it: an FSM apply that ends more or fewer links on replay than
// it did live breaks replay, so a change to it needs an FSM ops version.
const RenewalChainMax = 32

// RenewalTokenID returns the id of the successor of the token with id
// oldID, or false when oldID is not a token id. It is public: anyone who
// knows a token's id can work out its successor's, as they can see its
// name. What keeps the successor safe is its secret.
func RenewalTokenID(oldID string) (string, bool) {
	if !ValidAPITokenID(oldID) {
		return "", false
	}
	// hashStream never fails a read, so err is nil.
	id, err := randomBase62(&hashStream{seed: renewalIDLabel + "\x00" + oldID}, idLen)
	return APITokenIDPrefix + id, err == nil
}

// RenewalTokenName is the successor's name: the old name without the
// renewal part an earlier renewal added, then ".r-" and the new id's 12
// characters. A long stem is cut so the name stays within 64 characters.
func RenewalTokenName(oldName, newID string) string {
	stem := oldName
	if i := strings.LastIndex(stem, renewalNameSep); i > 0 && ValidAPITokenID(APITokenIDPrefix+stem[i+len(renewalNameSep):]) {
		stem = stem[:i]
	}
	suffix := renewalNameSep + strings.TrimPrefix(newID, APITokenIDPrefix)
	if len(stem)+len(suffix) > MaxTokenNameLen {
		stem = stem[:MaxTokenNameLen-len(suffix)]
	}
	return stem + suffix
}

// RenewalMessage is what the successor's secret is a MAC of: the old
// secret, the new id and the successor's creation time, each field
// length-prefixed so no two inputs share bytes.
func RenewalMessage(oldSecret, newID string, createdAt time.Time) []byte {
	out := make([]byte, 0, 8+len(oldSecret)+8+len(newID)+8)
	for _, field := range []string{oldSecret, newID} {
		out = binary.BigEndian.AppendUint64(out, uint64(len(field)))
		out = append(out, field...)
	}
	return binary.BigEndian.AppendUint64(out, uint64(createdAt.UnixNano()))
}

// RenewedAPIToken is the successor token whose secret is the 32-byte MAC
// mac, in the same encoding a minted secret has.
func RenewedAPIToken(newID string, mac []byte) (APIToken, error) {
	if !ValidAPITokenID(newID) || len(mac) != 32 {
		return APIToken{}, fmt.Errorf("identitywire: a renewed token needs a token id and a 32-byte MAC")
	}
	return APIToken{ID: newID, Secret: base64.RawURLEncoding.EncodeToString(mac)}, nil
}

// hashStream is an endless reader of SHA-256(seed || counter) blocks: the
// deterministic source RenewalTokenID draws its characters from, so it
// rejects the same bytes randomBase62 rejects from crypto/rand.
type hashStream struct {
	seed string
	ctr  uint64
	buf  []byte
}

func (h *hashStream) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		if len(h.buf) == 0 {
			sum := sha256.Sum256(binary.BigEndian.AppendUint64([]byte(h.seed), h.ctr))
			h.ctr++
			h.buf = sum[:]
		}
		c := copy(p[n:], h.buf)
		h.buf = h.buf[c:]
		n += c
	}
	return n, nil
}
