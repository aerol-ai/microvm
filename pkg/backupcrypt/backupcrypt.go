// Package backupcrypt encrypts a server's online backup while the server
// writes it, and opens it again for a restore (#2667). The archive inside
// is the same gzipped tar `sandboxd backup` writes. Around it is an age v1
// file (age-encryption.org/v1) with one stanza per recipient, so the key
// of any one recipient opens it alone.
//
// A recipient is one of three kinds:
//
//   - An age post-quantum public key (age1pq1..., ML-KEM-768 + X25519): the
//     customer's, recommended. The stock age tool opens the file with its
//     secret key.
//   - An age X25519 public key (age1...): a customer's classic key. Also
//     opened by the stock age tool. Not post-quantum.
//   - An AWS KMS symmetric key (awskms:<key ARN>): the operator's. The
//     server asks KMS to encrypt each backup's file key (kms:Encrypt), and
//     a restore asks KMS to decrypt it (kms:Decrypt), so the key never
//     leaves KMS and CloudTrail logs both. Its stanza is this package's own
//     (KMSStanzaType); the stock age tool skips it.
//
// Post-quantum and X25519 keys do not mix in one file (age refuses: the
// file would be only as strong as the classic key). The KMS stanza is
// AES-256, which a quantum computer does not break, so it joins either:
// with a post-quantum customer key the whole file is post-quantum.
//
// SB_BACKUP_RECIPIENTS lists them (ParseRecipients). With none, a backup
// is the plain tar.gz it always was, and Open still reads both kinds of
// file: the first bytes tell them apart, so old archives restore as they
// did.
package backupcrypt

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"filippo.io/age"
)

// The archive's formats, as the backup route's format header and the S3
// object's metadata name them.
const (
	// FormatPlain is a gzipped tar.
	FormatPlain = "tar.gz"
	// FormatAge is a gzipped tar inside an age v1 file.
	FormatAge = "tar.gz+age"
)

// ageMagic starts every age v1 file. A gzip stream starts 1f 8b, so the
// two never meet.
const ageMagic = "age-encryption.org/v1\n"

var (
	// ErrNoIdentity: the archive is encrypted and no key was given.
	ErrNoIdentity = errors.New("the backup is encrypted, and no key was given to open it (--identity)")
	// ErrWrongIdentity: none of the keys given is one of the archive's
	// recipients.
	ErrWrongIdentity = errors.New("the backup is encrypted, and none of the keys given opens it")
	// ErrNotEncrypted: a key was given, and the archive is plain: not the
	// encrypted file the caller expected.
	ErrNotEncrypted = errors.New("the backup is not encrypted, and a key was given (--identity): a plain file where an encrypted one was expected")
	// ErrOtherCell: the archive's KMS stanza is for another cell than the
	// one the restore expects (PinCell).
	ErrOtherCell = errors.New("the backup is of another cell")
	// ErrNotBackup: neither a gzip stream nor an age file.
	ErrNotBackup = errors.New("not a backup archive: neither a gzipped tar nor an age-encrypted one")
)

// maxRecipients bounds SB_BACKUP_RECIPIENTS. Each recipient adds a stanza
// to every backup and one more party who can read it; two is the plan
// (customer and operator), and a rotation briefly needs one more each.
const maxRecipients = 4

// nameShape is a recipient's name: it goes into the backup's headers and
// S3 metadata, so it is short and plain.
var nameShape = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// hybridPrefix starts an age post-quantum public key.
const hybridPrefix = "age1pq1"

// Recipient is one entry of SB_BACKUP_RECIPIENTS.
type Recipient struct {
	// Name says whose key it is: customer, operator.
	Name string
	// ID is what the backup's headers and metadata show of the key: an
	// X25519 key itself (age1...), age1pq-sha256:<fingerprint> for a
	// post-quantum key (about 2,000 characters, too long for S3
	// metadata), or awskms:<key ARN>.
	ID string
	// PostQuantum: an age post-quantum key. Always false for a KMS key,
	// which takes the label of the keys beside it.
	PostQuantum bool
	r           age.Recipient
	kms         *kmsKey
}

// ParseRecipients reads SB_BACKUP_RECIPIENTS: name=recipient pairs,
// separated by commas, such as
//
//	customer=age1pq1...,operator=awskms:<key ARN>
//
// An empty s is no recipient: backups stay plain. Any entry that does not
// parse fails the whole value, so a typo never means a backup with a key
// missing. A post-quantum and an X25519 key together are refused here,
// when the server starts, rather than at each backup.
func ParseRecipients(s string) ([]Recipient, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var out []Recipient
	names, ids := map[string]bool{}, map[string]bool{}
	var pq, classic string
	for _, part := range strings.Split(s, ",") {
		name, text, ok := strings.Cut(strings.TrimSpace(part), "=")
		name, text = strings.TrimSpace(name), strings.TrimSpace(text)
		if !ok || !nameShape.MatchString(name) {
			return nil, fmt.Errorf("%q is not name=recipient with a name of lower-case letters, digits and '-'", shorten(strings.TrimSpace(part)))
		}
		if names[name] {
			return nil, fmt.Errorf("recipient %s is named twice", name)
		}
		rc, err := parseRecipient(text)
		if err != nil {
			return nil, fmt.Errorf("recipient %s: %w", name, err)
		}
		if ids[rc.ID] {
			return nil, fmt.Errorf("recipient %s: the same key is named twice", name)
		}
		names[name], ids[rc.ID] = true, true
		rc.Name = name
		switch {
		case rc.PostQuantum:
			pq = name
		case rc.kms == nil:
			classic = name
		}
		out = append(out, rc)
	}
	if len(out) > maxRecipients {
		return nil, fmt.Errorf("%d recipients; at most %d", len(out), maxRecipients)
	}
	if pq != "" && classic != "" {
		return nil, fmt.Errorf("recipient %s is post-quantum and recipient %s is a classic X25519 key: a backup is only as strong as its weakest key, so age will not mix them. Use a post-quantum key (age1pq1...) for both", pq, classic)
	}
	return out, nil
}

func parseRecipient(text string) (Recipient, error) {
	switch {
	case strings.HasPrefix(text, KMSPrefix):
		k, err := parseKMSKey(strings.TrimPrefix(text, KMSPrefix))
		if err != nil {
			return Recipient{}, err
		}
		return Recipient{ID: KMSPrefix + k.arn, kms: k}, nil
	case strings.HasPrefix(text, hybridPrefix):
		r, err := age.ParseHybridRecipient(text)
		if err != nil {
			return Recipient{}, fmt.Errorf("not an age post-quantum public key: %w", err)
		}
		return Recipient{ID: Fingerprint(r), PostQuantum: true, r: r}, nil
	case strings.HasPrefix(text, "age1"):
		// age marks X25519 deprecated for new keys: it is not
		// post-quantum. A customer may still hold one; the docs
		// recommend age1pq1.
		r, err := age.ParseX25519Recipient(text) //nolint:staticcheck // see above
		if err != nil {
			return Recipient{}, fmt.Errorf("not an age X25519 public key: %w", err)
		}
		return Recipient{ID: r.String(), r: r}, nil
	}
	return Recipient{}, fmt.Errorf("%q is not an age public key (age1pq1... or age1...) or an AWS KMS key (%s<key ARN>)", shorten(text), KMSPrefix)
}

// Fingerprint is the ID of a post-quantum key: age1pq-sha256: and the
// first 16 bytes of the SHA-256 of its age1pq1 text, in hex. A reader of a
// backup's headers or metadata compares it with the key it expects.
func Fingerprint(r *age.HybridRecipient) string {
	sum := sha256.Sum256([]byte(r.String()))
	return "age1pq-sha256:" + hex.EncodeToString(sum[:16])
}

// shorten keeps an error readable when the text is a 2,000-character key.
func shorten(s string) string {
	if len(s) > 80 {
		return s[:77] + "..."
	}
	return s
}

// Describe is rs as the backup's recipients header and metadata carry it:
// name=ID pairs, separated by commas.
func Describe(rs []Recipient) string {
	parts := make([]string, len(rs))
	for i, r := range rs {
		parts[i] = r.Name + "=" + r.ID
	}
	return strings.Join(parts, ",")
}

// Encrypt returns a writer that encrypts what is written to it for rs and
// writes the age file to w. Close writes the last chunk; it does not close
// w.
//
// A KMS recipient is bound to cell (the node's cluster id) and to a new
// archive id, and calls KMS here, under ctx: if that call fails, so does
// Encrypt. A backup never goes on without one of its recipients.
func Encrypt(ctx context.Context, w io.Writer, rs []Recipient, cell string) (io.WriteCloser, error) {
	if len(rs) == 0 {
		return nil, errors.New("backupcrypt: no recipients to encrypt for")
	}
	// The KMS stanza takes the label of the age keys beside it: none
	// beside X25519 keys, "postquantum" beside post-quantum keys or alone.
	pq := true
	for _, r := range rs {
		if r.r != nil && !r.PostQuantum {
			pq = false
		}
	}
	ar := make([]age.Recipient, len(rs))
	for i, r := range rs {
		switch {
		case r.kms != nil:
			kr, err := newKMSRecipient(ctx, r.kms, cell, pq)
			if err != nil {
				return nil, err
			}
			ar[i] = kr
		case r.r != nil:
			ar[i] = r.r
		default:
			// Only ParseRecipients makes a Recipient with a key.
			return nil, fmt.Errorf("backupcrypt: recipient %q has no key", r.Name)
		}
	}
	return age.Encrypt(w, ar...)
}

// Open reads an archive from r and returns the gzipped tar inside it, and
// the archive's format. A plain archive is r itself, buffered, and only
// when ids is empty: a caller that gives a key expects an encrypted file,
// and a plain one in its place is refused (ErrNotEncrypted). An encrypted
// archive is decrypted with the first of ids that opens it. Each is tried
// on its own: a KMS key that cannot be reached does not stop an age key
// from opening the file, and when none opens it, the first hard error is
// the one reported. Each 64 KiB chunk is checked as it is read, and the end
// at the end, so a reader that reads to the end (a restore's scan) has
// checked every byte: a changed or cut file is a read error, never other
// bytes.
func Open(r io.Reader, ids []age.Identity) (io.Reader, string, error) {
	br := bufio.NewReader(r)
	head, err := br.Peek(len(ageMagic))
	if err != nil && !errors.Is(err, io.EOF) {
		// A short file is judged by what it has; a failed read is not a
		// verdict on the file.
		return nil, "", fmt.Errorf("read the backup: %w", err)
	}
	switch {
	case bytes.Equal(head, []byte(ageMagic)):
		if len(ids) == 0 {
			return nil, FormatAge, ErrNoIdentity
		}
		var hard error
		soft := make([]age.Identity, len(ids))
		for i, id := range ids {
			soft[i] = softIdentity{id: id, hard: &hard}
		}
		pr, err := age.Decrypt(br, soft...)
		var none *age.NoIdentityMatchError
		switch {
		case errors.As(err, &none) && hard != nil:
			return nil, FormatAge, fmt.Errorf("open the encrypted backup: %w", hard)
		case errors.As(err, &none):
			return nil, FormatAge, ErrWrongIdentity
		case err != nil:
			return nil, FormatAge, fmt.Errorf("open the encrypted backup: %w", err)
		}
		return pr, FormatAge, nil
	case len(head) >= 2 && head[0] == 0x1f && head[1] == 0x8b:
		if len(ids) > 0 {
			return nil, FormatPlain, ErrNotEncrypted
		}
		return br, FormatPlain, nil
	}
	return nil, "", ErrNotBackup
}

// softIdentity is id for Open: an error that is not "not mine" is kept
// in hard (the first only), and age is told "not mine", so it goes on to
// the next identity.
type softIdentity struct {
	id   age.Identity
	hard *error
}

func (s softIdentity) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	key, err := s.id.Unwrap(stanzas)
	if err != nil && !errors.Is(err, age.ErrIncorrectIdentity) {
		if *s.hard == nil {
			*s.hard = err
		}
		return nil, fmt.Errorf("%w: %v", age.ErrIncorrectIdentity, err)
	}
	return key, err
}
