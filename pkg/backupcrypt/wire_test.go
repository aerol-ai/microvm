package backupcrypt

import (
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/backupwire"
)

// agree checks that the operator's dependency-free check
// (backupwire.CheckRecipients) and this package's parser give the same
// answer on rs, and, when both take it, the same IDs: the ones a server
// sends and backup-push compares.
func agree(t *testing.T, rs []backupwire.Recipient) {
	t.Helper()
	wireErr := backupwire.CheckRecipients(rs)
	parsed, ageErr := ParseRecipients(backupwire.RecipientsLine(rs))
	if (wireErr == nil) != (ageErr == nil) {
		t.Fatalf("the operator's check says %v, sandboxd says %v, for %q", wireErr, ageErr, shorten(backupwire.RecipientsLine(rs)))
	}
	if wireErr == nil && len(rs) > 0 && backupwire.DescribeRecipients(rs) != Describe(parsed) {
		t.Fatalf("IDs differ: operator %q, server %q", backupwire.DescribeRecipients(rs), Describe(parsed))
	}
}

func TestValidatorAgreesWithAge(t *testing.T) {
	const kms = KMSPrefix + "arn:aws:kms:eu-west-1:111122223333:key/" + testKeyID
	for i := 0; i < 5; i++ {
		pq, classic := newHybrid(t).Recipient().String(), newX25519(t).Recipient().String()
		lists := [][]backupwire.Recipient{
			{{Name: "customer", Key: pq}, {Name: "operator", Key: kms}},
			{{Name: "customer", Key: classic}, {Name: "operator", Key: kms}},
			{{Name: "operator", Key: kms}},
			{{Name: "customer", Key: pq}},
			{{Name: "customer", Key: pq}, {Name: "old", Key: classic}},
			{{Name: "customer", Key: pq}, {Name: "again", Key: pq}},
			{{Name: "customer", Key: strings.ToUpper(pq)}},
			{{Name: "customer", Key: pq[:len(pq)-1]}},
			{{Name: "customer", Key: classic + "q"}},
		}
		// Every key with one character changed: the checksum catches it,
		// on both sides.
		for _, key := range []string{pq, classic} {
			for p := 8; p < len(key); p += 1 + len(key)/40 {
				c := byte('q')
				if key[p] == 'q' {
					c = 'p'
				}
				lists = append(lists, []backupwire.Recipient{{Name: "customer", Key: key[:p] + string(c) + key[p+1:]}})
			}
		}
		for _, rs := range lists {
			agree(t, rs)
		}
	}
}

// FuzzValidatorAgreesWithAge: a key the server's parser takes, the
// operator's check takes too, with the same ID, so a cell's real keys are
// never held back; and on any text the two agree.
func FuzzValidatorAgreesWithAge(f *testing.F) {
	f.Add(newHybrid(f).Recipient().String())
	f.Add(newX25519(f).Recipient().String())
	f.Add(KMSPrefix + "arn:aws:kms:eu-west-1:111122223333:key/" + testKeyID)
	f.Add("age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq")
	f.Fuzz(func(t *testing.T, key string) {
		if strings.ContainsAny(key, ",=") || strings.TrimSpace(key) != key {
			return // the line's own separators, which the list form does not carry
		}
		agree(t, []backupwire.Recipient{{Name: "customer", Key: key}})
	})
}
