package backuppush

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"

	"github.com/aerol-ai/microvm/pkg/backupwire"
)

const (
	specRecipients = "customer=age1pq-sha256:00112233445566778899aabbccddeeff,operator=awskms:" + testKey
	// sameSetOtherOrder is specRecipients as a server may list them.
	sameSetOtherOrder = "operator=awskms:" + testKey + ",customer=age1pq-sha256:00112233445566778899aabbccddeeff"
	// tampered names another customer key: a recipients file someone
	// changed.
	tampered = "customer=age1pq-sha256:ffeeddccbbaa99887766554433221100,operator=awskms:" + testKey
)

// encrypted makes a server send its archive as one with recipients does.
func encrypted(recipients string) func(http.Header) {
	return func(h http.Header) {
		h.Set(backupwire.HeaderFormat, backupwire.FormatEncrypted)
		h.Set(backupwire.HeaderRecipients, recipients)
	}
}

// An encrypted backup is stored as one: its key ends in .age, its type is
// not gzip, and its metadata names the format and the recipients, for the
// restore drill to compare with the cell's set.
func TestPushStoresAnEncryptedArchive(t *testing.T) {
	archive := randomBytes(t, MinPartSize+10)
	f := newFakeS3()
	o := options(f, start(t, &server{node: "aerolvm-server-0", archive: archive, mangle: encrypted(sameSetOtherOrder)}))
	o.RequireFormat, o.ExpectRecipients = backupwire.FormatEncrypted, specRecipients
	res, err := Push(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	key := "cells/aerolvm-cell-7/20261229T174054Z-aerolvm-server-0.tar.gz.age"
	if res.Key != key || res.Format != backupwire.FormatEncrypted || res.Recipients != sameSetOtherOrder {
		t.Fatalf("result %+v", res)
	}
	obj, ok := f.objects[key]
	if !ok {
		t.Fatalf("no object %s", key)
	}
	in := obj.in
	if aws.ToString(in.ContentType) != backupwire.ContentTypeEncrypted || in.Metadata[backupwire.S3MetaFormat] != backupwire.FormatEncrypted ||
		in.Metadata[backupwire.S3MetaRecipients] != sameSetOtherOrder {
		t.Fatalf("type %q, metadata %v", aws.ToString(in.ContentType), in.Metadata)
	}
}

// The backup job takes the cell's recipients from its spec, never from
// the file the server reads. A server that encrypted for others (the
// file was changed, or is not the spec's yet) or that sent a plain
// archive is refused, and nothing is uploaded: no backup encrypted for an
// unexpected key, and no plain one, ever reaches the bucket. The job
// fails, so the failing alert fires.
func TestPushRefusesABackupNotForTheSpecsKeys(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mangle func(http.Header)
		say    string
	}{
		{name: "another customer key", mangle: encrypted(tampered), say: `encrypted the backup for "` + tampered + `"`},
		{name: "a key missing", mangle: encrypted("operator=awskms:" + testKey), say: "the cell's spec names"},
		{name: "a key added", mangle: encrypted(specRecipients + ",extra=awskms:" + testKey), say: "the cell's spec names"},
		{name: "no recipients named", mangle: func(h http.Header) { h.Set(backupwire.HeaderFormat, backupwire.FormatEncrypted) }, say: "the cell's spec names"},
		{name: "a plain backup", say: "sent a tar.gz backup, and this cell's backups are tar.gz+age"},
		{name: "a server older than encryption", mangle: func(h http.Header) { h.Del(backupwire.HeaderFormat) }, say: "sent a tar.gz backup"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeS3()
			s := &server{node: "aerolvm-server-0", archive: randomBytes(t, 100), mangle: tc.mangle}
			o := options(f, start(t, s))
			o.RequireFormat, o.ExpectRecipients = backupwire.FormatEncrypted, specRecipients
			_, err := Push(context.Background(), o)
			if err == nil || !strings.Contains(err.Error(), "refused the backup") || !strings.Contains(err.Error(), tc.say) {
				t.Fatalf("err = %v, want it refused, saying %q", err, tc.say)
			}
			if f.next != 0 || len(f.objects) != 0 {
				t.Fatalf("%d uploads started, %d objects stored: want none", f.next, len(f.objects))
			}
		})
	}
	// A plain cell (no option) stores a plain backup, as before.
	f := newFakeS3()
	if _, err := Push(context.Background(), options(f, start(t, &server{node: "aerolvm-server-0", archive: randomBytes(t, 100)}))); err != nil || len(f.objects) != 1 {
		t.Fatalf("a plain cell: %v, %d objects", err, len(f.objects))
	}
	if sameRecipients(specRecipients, tampered) || !sameRecipients(specRecipients, sameSetOtherOrder) {
		t.Fatal("sameRecipients")
	}
	o := options(newFakeS3(), Server{Node: "aerolvm-server-0", URL: "http://x"})
	o.RequireFormat = "zip"
	if _, err := Push(context.Background(), o); !errors.Is(err, ErrUsage) {
		t.Fatalf("--require-format zip: %v", err)
	}
}
