package backupwire

import (
	"bytes"
	"strings"
	"testing"
)

// bech32Encode is BIP-173's encoder, for keys of any prefix and length:
// what age-keygen prints, as far as this check can tell.
func bech32Encode(hrp string, data []byte) string {
	var values []byte
	acc, bits := 0, 0
	for _, b := range data {
		acc = acc<<8 | int(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			values = append(values, byte(acc>>bits&31))
		}
	}
	if bits > 0 {
		values = append(values, byte(acc<<(5-bits)&31))
	}
	return bech32Values(hrp, values)
}

// bech32Values is hrp and the 5-bit values as bech32, with a valid
// checksum whatever the values are.
func bech32Values(hrp string, values []byte) string {
	values = append([]byte{}, values...)
	pm := bech32Polymod(append(append(bech32HRPExpand(hrp), values...), 0, 0, 0, 0, 0, 0)) ^ 1
	for i := 0; i < 6; i++ {
		values = append(values, byte(pm>>(5*(5-i))&31))
	}
	var b strings.Builder
	b.WriteString(hrp + "1")
	for _, v := range values {
		b.WriteByte(bech32Charset[v])
	}
	return b.String()
}

// badPadding is a 32-byte X25519 key whose four padding bits are not
// zero, with a valid checksum: age refuses it.
func badPadding() string {
	values := make([]byte, 52) // 260 bits: 256 and 4 of padding
	values[51] = 1
	return bech32Values(ageX25519HRP, values)
}

const testKMS = "awskms:arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"

func TestCheckRecipients(t *testing.T) {
	pq := bech32Encode(ageHybridHRP, bytes.Repeat([]byte{1}, hybridBytes))
	pq2 := bech32Encode(ageHybridHRP, bytes.Repeat([]byte{2}, hybridBytes))
	classic := bech32Encode(ageX25519HRP, bytes.Repeat([]byte{3}, x25519Bytes))
	badSum := pq[:len(pq)-1] + map[bool]string{true: "q", false: "p"}[pq[len(pq)-1] != 'q']
	many := []Recipient{{"a", pq}, {"b", pq2}, {"c", bech32Encode(ageHybridHRP, bytes.Repeat([]byte{4}, hybridBytes))},
		{"d", bech32Encode(ageHybridHRP, bytes.Repeat([]byte{5}, hybridBytes))}}
	for _, tc := range []struct {
		name string
		rs   []Recipient
		err  string
	}{
		{name: "none"},
		{name: "post-quantum customer and operator", rs: []Recipient{{"customer", pq}, {"operator", testKMS}}},
		{name: "X25519 customer and operator", rs: []Recipient{{"customer", classic}, {"operator", testKMS}}},
		{name: "operator alone", rs: []Recipient{{"operator", testKMS}}},
		{name: "four", rs: many},
		{name: "five", rs: append(many, Recipient{"e", testKMS}), err: "at most 4"},
		{name: "post-quantum beside X25519", rs: []Recipient{{"customer", pq}, {"old", classic}}, err: "recipient customer is post-quantum and recipient old is a classic X25519 key"},
		{name: "a bad name", rs: []Recipient{{"Customer", pq}}, err: "not lower-case"},
		{name: "a name twice", rs: []Recipient{{"a", pq}, {"a", testKMS}}, err: "named twice"},
		{name: "a key twice", rs: []Recipient{{"a", pq}, {"b", pq}}, err: "same key"},
		{name: "a bad checksum", rs: []Recipient{{"customer", badSum}}, err: "bad checksum"},
		{name: "upper case", rs: []Recipient{{"customer", strings.ToUpper(pq)}}, err: "is not an age public key"},
		{name: "upper case after the prefix", rs: []Recipient{{"customer", "age1" + strings.ToUpper(pq[4:])}}, err: "upper case"},
		{name: "a short post-quantum key", rs: []Recipient{{"customer", bech32Encode(ageHybridHRP, make([]byte, 100))}}, err: `"age1pq" key of 100 bytes`},
		{name: "a long X25519 key", rs: []Recipient{{"customer", bech32Encode(ageX25519HRP, make([]byte, 33))}}, err: `"age" key of 33 bytes`},
		{name: "another prefix", rs: []Recipient{{"customer", bech32Encode("age1xx", make([]byte, 32))}}, err: `"age1xx" key`},
		{name: "a secret key", rs: []Recipient{{"customer", "AGE-SECRET-KEY-PQ-1QQQQQQQQQQ"}}, err: "is not an age public key"},
		{name: "no separator", rs: []Recipient{{"customer", "age1"}}, err: "no bech32 separator"},
		{name: "a bad character", rs: []Recipient{{"customer", "age1qqqqqqqqbqqq"}}, err: "not a bech32 character"},
		{name: "bad padding", rs: []Recipient{{"customer", badPadding()}}, err: "bad padding"},
		{name: "a KMS alias", rs: []Recipient{{"operator", "awskms:arn:aws:kms:eu-west-1:111122223333:alias/backup"}}, err: "not an AWS KMS key ARN"},
		{name: "a KMS key id alone", rs: []Recipient{{"operator", "awskms:1234abcd-12ab-34cd-56ef-1234567890ab"}}, err: "not an AWS KMS key ARN"},
		{name: "unknown", rs: []Recipient{{"customer", "ssh-ed25519 AAAA"}}, err: "is not an age public key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckRecipients(tc.rs)
			if tc.err == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("err = %v, want it to say %q", err, tc.err)
			}
			if len(err.Error()) > 400 {
				t.Fatalf("a %d-character error: a key is quoted whole", len(err.Error()))
			}
		})
	}

	rs := []Recipient{{"customer", pq}, {"operator", testKMS}}
	if got := RecipientsLine(rs); got != "customer="+pq+",operator="+testKMS {
		t.Fatalf("RecipientsLine = %q", got)
	}
	d := DescribeRecipients(rs)
	if !strings.HasPrefix(d, "customer=age1pq-sha256:") || !strings.HasSuffix(d, ",operator="+testKMS) || len(d) > 200 {
		t.Fatalf("DescribeRecipients = %q", d)
	}
	if got := DescribeRecipients([]Recipient{{"customer", classic}}); got != "customer="+classic {
		t.Fatalf("an X25519 key is its own ID: %q", got)
	}
	if !HasCustomerKey(rs) || !HasCustomerKey([]Recipient{{"c", classic}}) || HasCustomerKey([]Recipient{{"operator", testKMS}}) || HasCustomerKey(nil) {
		t.Fatal("HasCustomerKey")
	}
}

// FuzzCheckRecipients: any two entries pass or are refused, never panic,
// and a pass keeps the rules: valid names, IDs of a known kind, no mix.
func FuzzCheckRecipients(f *testing.F) {
	pq := bech32Encode(ageHybridHRP, bytes.Repeat([]byte{1}, hybridBytes))
	classic := bech32Encode(ageX25519HRP, bytes.Repeat([]byte{3}, x25519Bytes))
	f.Add("customer", pq, "operator", testKMS)
	f.Add("customer", classic, "operator", testKMS)
	f.Add("a", pq, "b", classic)
	f.Add("a", "age1qqqqqqq", "b", "awskms:")
	f.Fuzz(func(t *testing.T, n1, k1, n2, k2 string) {
		rs := []Recipient{{n1, k1}, {n2, k2}}
		if CheckRecipients(rs) != nil {
			return
		}
		var pqs, classics int
		for _, part := range strings.Split(DescribeRecipients(rs), ",") {
			name, id, ok := strings.Cut(part, "=")
			switch {
			case !ok || !recipientName.MatchString(name):
				t.Fatalf("describes %q", part)
			case strings.HasPrefix(id, "age1pq-sha256:"):
				pqs++
			case strings.HasPrefix(id, "age1"):
				classics++
			case !strings.HasPrefix(id, "awskms:arn:"):
				t.Fatalf("an ID of no kind: %q", id)
			}
		}
		if pqs > 0 && classics > 0 {
			t.Fatal("post-quantum and X25519 passed together")
		}
	})
}
