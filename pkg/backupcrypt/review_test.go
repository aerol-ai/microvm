package backupcrypt

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
)

// kmsServer is a local KMS endpoint over TLS that offers only groups. It
// answers Encrypt and Decrypt as KMS's JSON protocol does, and counts the
// calls that got through the handshake.
func kmsServer(t *testing.T, arn string, configure func(*tls.Config)) (*httptest.Server, *int) {
	t.Helper()
	calls := 0
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		blob := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 64))
		key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, fileKeySize))
		_ = json.NewEncoder(w).Encode(map[string]string{"CiphertextBlob": blob, "Plaintext": key, "KeyId": arn})
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	configure(srv.TLS)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	roots := testRootCAs
	testRootCAs = pool
	load := loadAWSConfig
	loadAWSConfig = func(_ context.Context, region string) (aws.Config, error) {
		// The classic client trusts the test server too; the
		// post-quantum one replaces this client with its own.
		classic := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
		return aws.Config{Region: region, BaseEndpoint: aws.String(srv.URL), HTTPClient: classic,
			Credentials: credentials.NewStaticCredentialsProvider("AKIDEXAMPLE", "secret", "")}, nil
	}
	t.Cleanup(func() { testRootCAs, loadAWSConfig = roots, load })
	return srv, &calls
}

// The file key goes to KMS inside TLS. For a post-quantum file the client
// speaks only TLS 1.3 with a hybrid ML-KEM group, on Encrypt and on
// Decrypt, so a classical endpoint (P-256 only, or TLS 1.2) fails the
// call. A classic file (an X25519 customer key) takes the default client.
func TestPostQuantumFilesNeedPostQuantumTLS(t *testing.T) {
	const arn = "arn:aws:kms:eu-west-1:111122223333:key/" + testKeyID
	pqCustomer, classicCustomer := newHybrid(t).Recipient().String(), newX25519(t).Recipient().String()
	cases := []struct {
		name      string
		server    func(*tls.Config)
		customer  string
		stanzas   []*age.Stanza // what Unwrap sees beside the KMS stanza
		wantError bool
		// decryptError: Decrypt is post-quantum whatever the header says
		// (its stanza types are not checked yet), so a classical server
		// fails it even for a classic file.
		decryptError bool
	}{
		{name: "post-quantum file, P-256 only", server: func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP256} },
			customer: pqCustomer, stanzas: []*age.Stanza{{Type: hybridStanzaType}}, wantError: true, decryptError: true},
		{name: "post-quantum file, TLS 1.2 only", server: func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 },
			customer: pqCustomer, stanzas: []*age.Stanza{{Type: hybridStanzaType}}, wantError: true, decryptError: true},
		{name: "post-quantum file, X25519MLKEM768", server: func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768} },
			customer: pqCustomer, stanzas: []*age.Stanza{{Type: hybridStanzaType}}},
		{name: "operator only, P-256 only", server: func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP256} },
			wantError: true, decryptError: true},
		{name: "classic file, P-256 only", server: func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP256} },
			customer: classicCustomer, stanzas: []*age.Stanza{{Type: "X25519"}}, decryptError: true},
		{name: "classic file, X25519MLKEM768", server: func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768} },
			customer: classicCustomer, stanzas: []*age.Stanza{{Type: "X25519"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, calls := kmsServer(t, arn, tc.server)
			value := "operator=awskms:" + arn
			if tc.customer != "" {
				value = "customer=" + tc.customer + "," + value
			}
			_, err := Encrypt(context.Background(), io.Discard, parse(t, value), cellA)
			if gotErr := err != nil; gotErr != tc.wantError {
				t.Fatalf("Encrypt: %v, want an error %v", err, tc.wantError)
			}
			if tc.wantError && (!strings.Contains(err.Error(), "KMS Encrypt with "+arn) || *calls != 0) {
				t.Fatalf("Encrypt: %v, %d calls reached KMS; want a refused handshake", err, *calls)
			}
			kms := &age.Stanza{Type: KMSStanzaType, Args: []string{testKeyID, cellA, strings.Repeat("a", 32)}, Body: []byte("blob")}
			_, err = kmsIdentity(t, arn).Unwrap(append(tc.stanzas, kms))
			if gotErr := err != nil; gotErr != tc.decryptError {
				t.Fatalf("Unwrap: %v, want an error %v", err, tc.decryptError)
			}
		})
	}
	if c := pqTLSConfig(); c.MinVersion != tls.VersionTLS13 || len(c.CurvePreferences) == 0 {
		t.Fatalf("pqTLSConfig %+v", c)
	}
	for _, g := range pqTLSConfig().CurvePreferences {
		if g != tls.X25519MLKEM768 && g != tls.SecP256r1MLKEM768 && g != tls.SecP384r1MLKEM1024 {
			t.Fatalf("a classical group %v in the post-quantum list", g)
		}
	}
}

// A restore that names its cell opens only a KMS stanza for that cell:
// anyone who may encrypt with the key for another cell, or holds a
// customer's public key, can make a file that opens.
func TestPinCell(t *testing.T) {
	k, arn := newTestKMS(t)
	sealed := seal(t, parse(t, "operator=awskms:"+arn), cellA, gzipped(t, []byte("x")))
	for _, tc := range []struct {
		name, cell string
		want       error
	}{
		{name: "its own cell", cell: cellA},
		{name: "no cell named", cell: ""},
		{name: "another cell", cell: cellB, want: ErrOtherCell},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ids := []age.Identity{kmsIdentity(t, arn), newHybrid(t)}
			PinCell(ids, tc.cell)
			before := k.decrypts.Load()
			_, _, err := Open(bytes.NewReader(sealed), ids)
			if !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if tc.want != nil && k.decrypts.Load() != before {
				t.Fatal("a stanza of another cell went to KMS")
			}
		})
	}
}

// A key that is given and a plain archive in its place: refused, so a
// swapped file is not restored as if it were the encrypted backup.
func TestOpenRefusesAPlainFileWithAKey(t *testing.T) {
	if _, _, err := Open(bytes.NewReader(gzipped(t, []byte("x"))), []age.Identity{newHybrid(t)}); !errors.Is(err, ErrNotEncrypted) {
		t.Fatalf("err = %v, want %v", err, ErrNotEncrypted)
	}
}

// Each key is tried on its own: a KMS key that cannot be reached does not
// stop the customer's key, and the KMS error is the one reported when no
// key opens the file.
func TestOpenTriesEachKey(t *testing.T) {
	k, arn := newTestKMS(t)
	cust := newHybrid(t)
	sealed := seal(t, parse(t, "customer="+cust.Recipient().String()+",operator=awskms:"+arn), cellA, gzipped(t, []byte("x")))
	k.Disable(testKeyID, true)
	if _, _, err := Open(bytes.NewReader(sealed), []age.Identity{kmsIdentity(t, arn), cust}); err != nil {
		t.Fatalf("KMS down, the customer's key given second: %v", err)
	}
	_, _, err := Open(bytes.NewReader(sealed), []age.Identity{kmsIdentity(t, arn), newHybrid(t)})
	if err == nil || !strings.Contains(err.Error(), "KMS Decrypt with "+arn) {
		t.Fatalf("KMS down, no other key that opens it: %v, want the KMS error", err)
	}
}

// A multi-Region key has one id in every region, so a file can hold two
// stanzas with it: each is tried, and the first error is kept.
func TestUnwrapTriesEveryStanzaOfTheKey(t *testing.T) {
	_, arn := newTestKMS(t)
	rs := parse(t, "operator=awskms:"+arn)
	kr, err := newKMSRecipient(context.Background(), rs[0].kms, cellA, true)
	if err != nil {
		t.Fatal(err)
	}
	good, err := kr.Wrap(bytes.Repeat([]byte{3}, fileKeySize))
	if err != nil {
		t.Fatal(err)
	}
	bad := *good[0]
	bad.Body = append([]byte{}, good[0].Body...)
	bad.Body[len(bad.Body)-1] ^= 1
	id := kmsIdentity(t, arn)
	if key, err := id.Unwrap([]*age.Stanza{&bad, good[0]}); err != nil || !bytes.Equal(key, bytes.Repeat([]byte{3}, fileKeySize)) {
		t.Fatalf("a bad stanza, then a good one: %x, %v", key, err)
	}
	if _, err := id.Unwrap([]*age.Stanza{&bad, &bad}); err == nil || !strings.Contains(err.Error(), "KMS Decrypt") {
		t.Fatalf("two bad stanzas: %v", err)
	}
}
