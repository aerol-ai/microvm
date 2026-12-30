package backupwire

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Recipient is one key a cell's backups are encrypted for (#2667), as the
// AerolCluster's spec.backup.recipients names it: Name says whose key it
// is (customer, operator), Key is an age public key (age1pq1...
// post-quantum, or age1... X25519) or the operator's AWS KMS key
// (awskms:<key ARN>).
type Recipient struct {
	Name string
	Key  string
}

// MaxRecipients bounds the list, as SB_BACKUP_RECIPIENTS does.
const MaxRecipients = 4

var (
	recipientName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	kmsKeyARN     = regexp.MustCompile(`^awskms:arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/(mrk-[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$`)
)

// The age public key kinds, by their bech32 prefix, with the bytes each
// holds: an X25519 key, and the hybrid ML-KEM-768 (1184 bytes) + X25519
// (32 bytes) key.
const (
	ageX25519HRP = "age"
	ageHybridHRP = "age1pq"
	x25519Bytes  = 32
	hybridBytes  = 1184 + 32
)

// CheckRecipients holds rs to the rules sandboxd's SB_BACKUP_RECIPIENTS
// parser holds them to (pkg/backupcrypt ParseRecipients), with no
// dependency beyond the standard library, for the operator: a name of
// lower-case letters, digits and '-', unique; a key that is an age public
// key with a valid bech32 checksum and the right length, or a KMS key ARN
// (never an alias); each key once; at most MaxRecipients; and never a
// post-quantum key beside an X25519 one (age refuses to write such a
// file). A key that passes here and that sandboxd still refuses fails the
// backup, never the server (the live file). TestValidatorAgreesWithAge
// (pkg/backupcrypt) keeps the two in step.
func CheckRecipients(rs []Recipient) error {
	if len(rs) > MaxRecipients {
		return fmt.Errorf("%d recipients; at most %d", len(rs), MaxRecipients)
	}
	names, ids := map[string]bool{}, map[string]bool{}
	var pq, classic string
	for _, r := range rs {
		if !recipientName.MatchString(r.Name) {
			return fmt.Errorf("recipient name %q is not lower-case letters, digits and '-' (at most 32)", shorten(r.Name))
		}
		if names[r.Name] {
			return fmt.Errorf("recipient %s is named twice", r.Name)
		}
		id, kind, err := recipientID(r.Key)
		if err != nil {
			return fmt.Errorf("recipient %s: %w", r.Name, err)
		}
		if ids[id] {
			return fmt.Errorf("recipient %s: the same key is named twice", r.Name)
		}
		names[r.Name], ids[id] = true, true
		switch kind {
		case ageHybridHRP:
			pq = r.Name
		case ageX25519HRP:
			classic = r.Name
		}
	}
	if pq != "" && classic != "" {
		return fmt.Errorf("recipient %s is post-quantum and recipient %s is a classic X25519 key: a backup is only as strong as its weakest key. Use a post-quantum key (age1pq1...) for both", pq, classic)
	}
	return nil
}

// RecipientsLine is rs as sandboxd reads it (SB_BACKUP_RECIPIENTS, or the
// recipients file): name=key pairs, separated by commas.
func RecipientsLine(rs []Recipient) string {
	parts := make([]string, len(rs))
	for i, r := range rs {
		parts[i] = r.Name + "=" + r.Key
	}
	return strings.Join(parts, ",")
}

// DescribeRecipients is rs as a server's HeaderRecipients names them: what
// the backup job compares with what a server sent (backup-push
// --expect-recipients), and the S3 object's S3MetaRecipients. It is
// pkg/backupcrypt Describe of the same list. rs must pass
// CheckRecipients.
func DescribeRecipients(rs []Recipient) string {
	parts := make([]string, len(rs))
	for i, r := range rs {
		id, _, _ := recipientID(r.Key)
		parts[i] = r.Name + "=" + id
	}
	return strings.Join(parts, ",")
}

// HasCustomerKey reports whether rs holds an age key: a key someone other
// than the operator holds. A list of KMS keys alone does not.
func HasCustomerKey(rs []Recipient) bool {
	for _, r := range rs {
		if _, kind, err := recipientID(r.Key); err == nil && kind != "awskms" {
			return true
		}
	}
	return false
}

// recipientID is the key's ID (pkg/backupcrypt Recipient.ID) and its kind:
// ageHybridHRP, ageX25519HRP or "awskms".
func recipientID(key string) (id, kind string, err error) {
	switch {
	case strings.HasPrefix(key, "awskms:"):
		if !kmsKeyARN.MatchString(key) {
			return "", "", errors.New("not an AWS KMS key ARN (awskms:arn:aws:kms:<region>:<account>:key/<key id>; an alias may point at another key later)")
		}
		return key, "awskms", nil
	case strings.HasPrefix(key, "age1"):
		hrp, n, err := bech32Bytes(key)
		if err != nil {
			return "", "", fmt.Errorf("not an age public key: %w", err)
		}
		switch {
		case hrp == ageHybridHRP && n == hybridBytes:
			sum := sha256.Sum256([]byte(key))
			return "age1pq-sha256:" + hex.EncodeToString(sum[:16]), ageHybridHRP, nil
		case hrp == ageX25519HRP && n == x25519Bytes:
			return key, ageX25519HRP, nil
		}
		return "", "", fmt.Errorf("not an age public key: a %q key of %d bytes", hrp, n)
	}
	return "", "", fmt.Errorf("%q is not an age public key (age1pq1... or age1...) or an AWS KMS key (awskms:<key ARN>)", shorten(key))
}

// shorten keeps an error readable when the text is a 2,000-character key.
func shorten(s string) string {
	if len(s) > 80 {
		return s[:77] + "..."
	}
	return s
}

// bech32Charset is BIP-173's alphabet, as age uses it.
const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

// bech32Bytes checks s as bech32 (BIP-173, with no length limit, as age
// reads it) and returns its human-readable part and how many bytes its
// data holds.
func bech32Bytes(s string) (hrp string, n int, err error) {
	// age compares the prefix as written, so only lower case is a key.
	if strings.ToLower(s) != s {
		return "", 0, errors.New("upper case: age keys are lower case")
	}
	pos := strings.LastIndex(s, "1")
	if pos < 1 || pos+7 > len(s) {
		return "", 0, errors.New("no bech32 separator")
	}
	hrp = s[:pos]
	values := make([]byte, 0, len(s)-pos-1)
	for _, c := range s[pos+1:] {
		d := strings.IndexRune(bech32Charset, c)
		if d < 0 {
			return "", 0, fmt.Errorf("%q is not a bech32 character", c)
		}
		values = append(values, byte(d))
	}
	if bech32Polymod(append(bech32HRPExpand(hrp), values...)) != 1 {
		return "", 0, errors.New("bad checksum: a character is wrong or missing")
	}
	data := values[:len(values)-6]
	bits := len(data) * 5
	// As age's convertBits: fewer than five bits left over, all zero.
	if rem := bits % 8; rem >= 5 || (rem > 0 && data[len(data)-1]&(1<<uint(rem)-1) != 0) {
		return "", 0, errors.New("bad padding")
	}
	return hrp, bits / 8, nil
}

func bech32Polymod(values []byte) uint32 {
	gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>uint(i))&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

func bech32HRPExpand(hrp string) []byte {
	out := make([]byte, 0, len(hrp)*2+1)
	for _, c := range hrp {
		out = append(out, byte(c>>5))
	}
	out = append(out, 0)
	for _, c := range hrp {
		out = append(out, byte(c&31))
	}
	return out
}
