package backupcrypt

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"

	"filippo.io/age"
)

// FuzzKMSStanza feeds KMS stanzas of any shape to the identity. It must
// never panic, never call KMS for a stanza that fails a check, and only
// return a file key for the stanza as it was written: KMS checks the
// ciphertext and its context.
func FuzzKMSStanza(f *testing.F) {
	k, arn := newTestKMS(f)
	rs := parse(f, "operator=awskms:"+arn)
	kr, err := newKMSRecipient(context.Background(), rs[0].kms, cellA, true)
	if err != nil {
		f.Fatal(err)
	}
	want := bytes.Repeat([]byte{7}, fileKeySize)
	good, err := kr.Wrap(want)
	if err != nil {
		f.Fatal(err)
	}
	g := good[0]
	f.Add(g.Type, strings.Join(g.Args, " "), g.Body)
	f.Add(g.Type, g.Args[0], g.Body)
	f.Add(g.Type, g.Args[0]+" "+cellB+" "+g.Args[2], g.Body)
	f.Add(g.Type, strings.Join(g.Args, " ")+" x", g.Body[:10])
	f.Add("X25519", g.Args[1], g.Body)
	f.Add(g.Type, otherKeyID+" "+cellA+" "+g.Args[2], g.Body)
	id := kmsIdentity(f, arn)
	f.Fuzz(func(t *testing.T, typ, args string, body []byte) {
		s := &age.Stanza{Type: typ, Args: strings.Fields(args), Body: body}
		before := k.decrypts.Load()
		key, err := id.Unwrap([]*age.Stanza{s})
		called := k.decrypts.Load() != before
		ok := typ == KMSStanzaType && len(s.Args) == 3 && s.Args[0] == testKeyID && cellShape.MatchString(s.Args[1]) &&
			archiveShape.MatchString(s.Args[2]) && len(body) > 0 && len(body) <= maxWrappedKey
		if called != ok {
			t.Fatalf("KMS asked %v for a stanza that passes the checks %v: %s %q, %d-byte body", called, ok, typ, s.Args, len(body))
		}
		if err == nil && (strings.Join(s.Args, " ") != strings.Join(g.Args, " ") || !bytes.Equal(body, g.Body) || !bytes.Equal(key, want)) {
			t.Fatalf("a changed stanza opened: %s %q to %x", typ, s.Args, key)
		}
	})
}

// FuzzParseRecipients: any SB_BACKUP_RECIPIENTS value parses or is
// refused, never panics, and a parse keeps its bounds and never mixes
// post-quantum with X25519.
func FuzzParseRecipients(f *testing.F) {
	f.Add("customer=" + newHybrid(f).Recipient().String() + ",operator=awskms:arn:aws:kms:eu-west-1:111122223333:key/" + testKeyID)
	f.Add("customer=" + newX25519(f).Recipient().String())
	f.Add("operator=awskms:arn:aws:kms:eu-west-1:1:key/mrk-0123456789abcdef0123456789abcdef")
	f.Add("a=age1,b=")
	f.Add("x=awskms:arn:aws:kms:::key/:")
	f.Fuzz(func(t *testing.T, s string) {
		rs, err := ParseRecipients(s)
		if err != nil {
			return
		}
		if len(rs) > maxRecipients {
			t.Fatalf("%d recipients", len(rs))
		}
		pq, classic := false, false
		for _, r := range rs {
			if !nameShape.MatchString(r.Name) || r.ID == "" || (r.r == nil) == (r.kms == nil) {
				t.Fatalf("recipient %+v", r)
			}
			pq = pq || r.PostQuantum
			classic = classic || (r.r != nil && !r.PostQuantum)
		}
		if pq && classic {
			t.Fatal("post-quantum and X25519 keys parsed together")
		}
	})
}

// FuzzOpen: any bytes go through Open and a read to the end without a
// panic. A mutation of the written archive never opens to other bytes:
// that would take new ciphertext, which random changes do not make.
func FuzzOpen(f *testing.F) {
	_, arn := newTestKMS(f)
	cust := newHybrid(f)
	plain := gzipped(f, []byte("MANIFEST.txt"))
	sealed := seal(f, parse(f, "customer="+cust.Recipient().String()+",operator=awskms:"+arn), cellA, plain)
	f.Add(sealed)
	f.Add(sealed[:len(sealed)-3])
	f.Add(plain)
	f.Add([]byte(ageMagic))
	f.Add([]byte(ageMagic + "-> " + KMSStanzaType + " " + testKeyID + " " + cellA + " " + strings.Repeat("a", 32) + "\nAAAA\n---"))
	ids := []age.Identity{cust, kmsIdentity(f, arn)}
	f.Fuzz(func(t *testing.T, b []byte) {
		r, format, err := Open(bytes.NewReader(b), ids)
		if err != nil {
			return
		}
		got, err := io.ReadAll(r)
		if err != nil || format == FormatPlain {
			return
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("an age file opened to %d bytes the test never wrote", len(got))
		}
	})
}
