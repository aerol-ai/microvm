package secrets

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/aerol-ai/microvm/pkg/ringwire"
)

// A move from one AWS KMS key to another (#1994). AWS KMS ciphertext does
// not say which key it is under, so the rows and the server-key file carry
// the name beside the bytes (WrappedUnder) and the sweep moves what is not
// under the key that seals now.

// awsCell is a node's key-store client as sandboxd builds it (limited, then
// routed) on the fake AWS KMS: it seals with keyID and opens with keyID and
// the decrypt keys.
func awsCell(t *testing.T, api *FakeAWSKMSAPI, keyID string, decrypt ...string) DataKeyWrapper {
	t.Helper()
	w, err := NewWrapper(context.Background(), ProviderOptions{
		Name: ProviderAWSKMS, AWSKMSKeyID: keyID, AWSKMSDecryptKeyIDs: decrypt,
		Wrapper: NewAWSKMSWithClient(api, keyID, decrypt...),
	})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func awsKeys(t *testing.T) *FakeAWSKMSAPI {
	t.Helper()
	api := NewFakeAWSKMSAPI()
	for _, id := range []string{"key-a", "key-b", "key-c"} {
		api.AddKey(id)
	}
	api.SetAlias("alias/cell", "key-b")
	return api
}

// sealNamed seals a row as KMSProvider.Put does: the key it went under is
// named when w says.
func sealNamed(t *testing.T, w DataKeyWrapper, b SealBinding) []byte {
	t.Helper()
	sealed, err := sealRawEnvelopeNamed([]byte(`{"env":{"K":"v"}}`), []string{"n1"}, b, func(dek []byte) ([]byte, string, error) {
		return wrapNamed(context.Background(), w, dek, EncryptionContextForBinding(b))
	})
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

func rowUnder(t *testing.T, sealed []byte) string {
	t.Helper()
	env, err := parseEnvelope(sealed)
	if err != nil {
		t.Fatal(err)
	}
	return env.WrappedUnder
}

func openRow(w DataKeyWrapper, sealed []byte, b SealBinding) ([]byte, error) {
	return OpenRawEnvelopeExternalBound(sealed, b, func(wr []byte) ([]byte, error) {
		return w.Unwrap(context.Background(), wr, EncryptionContextForBinding(b))
	})
}

func TestAWSKeyVersion(t *testing.T) {
	for in, want := range map[string]string{
		"key-a":                "awskms:key-a",
		" key-a ":              "awskms:key-a",
		"mrk-key-b":            "awskms:mrk-key-b",
		FakeAWSKeyARN("key-b"): "awskms:key-b",
		"alias/cell":           "",
		"arn:aws:kms:test-region:test-account:alias/cell": "",
		"arn:aws:kms:test-region:test-account:key/":       "",
		"arn:aws:kms:test-region:test-account":            "",
		"key/with/slash":                                  "",
		"":                                                "",
	} {
		got, ok := AWSKeyVersion(in)
		if got != want || ok != (want != "") {
			t.Fatalf("AWSKeyVersion(%q) = %q %v, want %q", in, got, ok, want)
		}
	}
}

func TestNewAWSKMSDropsTheSealingKeyAndBlanks(t *testing.T) {
	a := NewAWSKMSWithClient(NewFakeAWSKMSAPI(), " key-b ", "", " key-b", "key-a", "  ")
	if a.keyID != "key-b" || !reflect.DeepEqual(a.decryptKeyIDs, []string{"key-a"}) {
		t.Fatalf("key %q, decrypt keys %q", a.keyID, a.decryptKeyIDs)
	}
}

// Unwrap opens a row with the sealing key or a listed decrypt key, and with
// no other key: a row under a key the node does not list is retired here.
func TestAWSKMSOpensWithItsListedKeys(t *testing.T) {
	ctx := context.Background()
	api := awsKeys(t)
	dek := bytes.Repeat([]byte{7}, 32)
	encCtx := map[string]string{"ref": "r"}
	under := map[string][]byte{}
	for _, id := range []string{"key-a", "key-b", "key-c"} {
		w, err := NewAWSKMSWithClient(api, id).Wrap(ctx, dek, encCtx)
		if err != nil {
			t.Fatal(err)
		}
		under[id] = w
	}
	cases := []struct {
		name    string
		seal    string
		decrypt []string
		row     string
		disable string
		want    error
		calls   int
		// pending is a key pending deletion: KMS answers with
		// KMSInvalidStateException, and only the state of the key the
		// failed call used tells a revoke from an outage.
		pending string
	}{
		{"the sealing key's own row", "key-b", nil, "key-b", "", nil, 1, ""},
		{"the old key, listed (the move)", "key-b", []string{"key-a"}, "key-a", "", nil, 2, ""},
		{"the next key, listed (before the move)", "key-a", []string{"key-b"}, "key-b", "", nil, 2, ""},
		{"listed by key ARN", "key-b", []string{FakeAWSKeyARN("key-a")}, "key-a", "", nil, 2, ""},
		{"sealing through an alias", "alias/cell", []string{"key-a"}, "key-a", "", nil, 2, ""},
		{"the old key, not listed", "key-b", nil, "key-a", "", ErrKeyVersionRetired, 1, ""},
		{"under none of the listed keys", "key-b", []string{"key-a"}, "key-c", "", ErrKeyVersionRetired, 2, ""},
		{"the listed key disabled is a revoke", "key-b", []string{"key-a"}, "key-a", "key-a", ErrKeyRevoked, 2, ""},
		{"the sealing key disabled is a revoke", "key-b", []string{"key-a"}, "key-b", "key-b", ErrKeyRevoked, 1, ""},
		{"the listed key pending deletion is a revoke", "key-b", []string{"key-a"}, "key-a", "", ErrKeyRevoked, 2, "key-a"},
		{"the sealing key pending deletion is a revoke", "key-b", []string{"key-a"}, "key-b", "", ErrKeyRevoked, 1, "key-b"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.disable != "" {
				api.Disable(tc.disable, true)
				defer api.Disable(tc.disable, false)
			}
			if tc.pending != "" {
				api.PendDeletion(tc.pending, true)
				defer api.PendDeletion(tc.pending, false)
			}
			before := api.Decrypts
			got, err := NewAWSKMSWithClient(api, tc.seal, tc.decrypt...).Unwrap(ctx, under[tc.row], encCtx)
			switch {
			case tc.want == nil && (err != nil || !bytes.Equal(got, dek)):
				t.Fatalf("Unwrap = %x %v", got, err)
			case tc.want != nil && !errors.Is(err, tc.want):
				t.Fatalf("Unwrap error = %v, want %v", err, tc.want)
			}
			if calls := api.Decrypts - before; calls != tc.calls {
				t.Fatalf("%d Decrypt calls, want %d", calls, tc.calls)
			}
		})
	}
	// KMS may answer with only the error code: still another key's row.
	stub := &stubKMS{decryptErr: stubAPIError{code: "IncorrectKeyException"}}
	if _, err := NewAWSKMSWithClient(stub, "key-b", "key-a").Unwrap(ctx, []byte("x"), nil); !errors.Is(err, ErrKeyVersionRetired) {
		t.Fatalf("IncorrectKeyException by code = %v", err)
	}
}

func TestAWSKMSWrapNamed(t *testing.T) {
	ctx := context.Background()
	api := awsKeys(t)
	name := func(a *AWSKMS) string {
		t.Helper()
		_, under, err := a.WrapNamed(ctx, []byte("dek"), nil)
		if err != nil {
			t.Fatal(err)
		}
		return under
	}
	if got := name(NewAWSKMSWithClient(api, "key-a")); got != "awskms:key-a" {
		t.Fatalf("key id names %q", got)
	}
	alias := NewAWSKMSWithClient(api, "alias/cell")
	if got := name(alias); got != "awskms:key-b" {
		t.Fatalf("alias names %q, want the key it points at", got)
	}
	// An alias moved to another key: the rows name the key Encrypt used.
	api.SetAlias("alias/cell", "key-c")
	if got := name(alias); got != "awskms:key-c" {
		t.Fatalf("moved alias names %q", got)
	}
	// An answer with no key id names nothing; the row is still sealed.
	if w, under, err := NewAWSKMSWithClient(&stubKMS{ciphertext: []byte("w")}, "key-a").WrapNamed(ctx, []byte("dek"), nil); err != nil || under != "" || string(w) != "w" {
		t.Fatalf("no key id = %q %q %v", w, under, err)
	}
	if _, _, err := (*AWSKMS)(nil).WrapNamed(ctx, []byte("dek"), nil); !errors.Is(err, ErrProviderUnavailable) {
		t.Fatalf("nil client = %v", err)
	}
	api.Disable("key-a", true)
	if _, _, err := NewAWSKMSWithClient(api, "key-a").WrapNamed(ctx, []byte("dek"), nil); !errors.Is(err, ErrKeyRevoked) {
		t.Fatalf("disabled key = %v", err)
	}
}

// noDescribe answers DescribeKey with nothing at all.
type noDescribe struct{ stubKMS }

func (noDescribe) DescribeKey(context.Context, *kms.DescribeKeyInput, ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	return nil, nil
}

// AWS KMS names a version only while a move is under way, so a cell that
// never moves never rewraps (and makes no extra call).
func TestAWSKMSCurrentKeyVersion(t *testing.T) {
	ctx := context.Background()
	api := awsKeys(t)
	cases := []struct {
		name string
		a    *AWSKMS
		want string
		err  error
	}{
		{"one key: nothing to move between", NewAWSKMSWithClient(api, "key-a"), "", errNoKeyVersions},
		{"nil", nil, "", errNoKeyVersions},
		{"key id", NewAWSKMSWithClient(&stubKMS{describeErr: errors.New("no call expected")}, "key-b", "key-a"), "awskms:key-b", nil},
		{"key ARN", NewAWSKMSWithClient(&stubKMS{describeErr: errors.New("no call expected")}, FakeAWSKeyARN("key-b"), "key-a"), "awskms:key-b", nil},
		{"alias: the key it points at now", NewAWSKMSWithClient(api, "alias/cell", "key-a"), "awskms:key-b", nil},
		{"alias ARN", NewAWSKMSWithClient(api, "arn:aws:kms:test-region:test-account:alias/cell", "key-a"), "awskms:key-b", nil},
		{"alias gone", NewAWSKMSWithClient(api, "alias/gone", "key-a"), "", ErrKeyRevoked},
		{"describe throttled", NewAWSKMSWithClient(&stubKMS{describeErr: stubAPIError{code: "ThrottlingException"}}, "alias/cell", "key-a"), "", ErrProviderThrottled},
		{"describe names no ARN", NewAWSKMSWithClient(&stubKMS{}, "alias/cell", "key-a"), "", ErrProviderUnavailable},
		{"describe answers nothing", NewAWSKMSWithClient(&noDescribe{}, "alias/cell", "key-a"), "", ErrProviderUnavailable},
	}
	for _, tc := range cases {
		got, err := tc.a.CurrentKeyVersion(ctx)
		if got != tc.want || !errors.Is(err, tc.err) || (tc.err == nil) != (err == nil) {
			t.Fatalf("%s: %q %v, want %q %v", tc.name, got, err, tc.want, tc.err)
		}
	}
	// Through the limiter and the router, as the sweep asks.
	if v, ok, err := CurrentKeyVersion(ctx, awsCell(t, api, "key-a")); v != "" || ok || err != nil {
		t.Fatalf("one key: %q %v %v", v, ok, err)
	}
	if v, ok, err := CurrentKeyVersion(ctx, awsCell(t, api, "key-b", "key-a")); v != "awskms:key-b" || !ok || err != nil {
		t.Fatalf("a move: %q %v %v", v, ok, err)
	}
}

// The name comes back through the limiter and the router; a key store that
// does not name its key names nothing.
func TestWrapNamedThroughTheChain(t *testing.T) {
	ctx := context.Background()
	api := awsKeys(t)
	if _, under, err := wrapNamed(ctx, awsCell(t, api, "key-a"), []byte("dek"), nil); err != nil || under != "awskms:key-a" {
		t.Fatalf("chain names %q %v", under, err)
	}
	fake, _ := NewFakeKMS()
	plain, err := NewWrapper(ctx, ProviderOptions{Name: ProviderAWSKMS, Wrapper: fake})
	if err != nil {
		t.Fatal(err)
	}
	if w, under, err := wrapNamed(ctx, plain, []byte("dek"), nil); err != nil || under != "" || len(w) == 0 {
		t.Fatalf("an unnamed key store: %q %v", under, err)
	}
	if w, under, err := wrapNamed(ctx, NewLimitedWrapper(fake, 2, nil), []byte("dek"), nil); err != nil || under != "" || len(w) == 0 {
		t.Fatalf("limiter over an unnamed key store: %q %v", under, err)
	}
	if w, under, err := wrapNamed(ctx, fake, []byte("dek"), nil); err != nil || under != "" || len(w) == 0 {
		t.Fatalf("an unnamed key store alone: %q %v", under, err)
	}
	openOnly := NewRouter(ProviderLocal, nil, map[string]DataKeyWrapper{ProviderAWSKMS: NewAWSKMSWithClient(api, "key-a")})
	if _, _, err := openOnly.WrapNamed(ctx, []byte("dek"), nil); !errors.Is(err, ErrProviderUnavailable) {
		t.Fatalf("a router that only opens sealed: %v", err)
	}
	if _, _, err := (*Router)(nil).WrapNamed(ctx, []byte("dek"), nil); !errors.Is(err, ErrProviderUnavailable) {
		t.Fatalf("nil router: %v", err)
	}
}

// TestAWSKeyMoveRewrapsEveryRow (#1994, R3-P2-2's AWS case): a cell moves
// from key A to key B in the runbook's steps, and every row and the
// server-key file end up under B, with the sweep's count (ClassifyRow,
// StaleRingKeys) showing what is left until then.
func TestAWSKeyMoveRewrapsEveryRow(t *testing.T) {
	ctx := context.Background()
	api := awsKeys(t)
	b := rewrapBinding("sb-2")
	stale := func(w DataKeyWrapper, row []byte) bool {
		t.Helper()
		current, _, err := CurrentKeyVersion(ctx, w)
		if err != nil {
			t.Fatal(err)
		}
		state, err := ClassifyRow(row, nil, ProviderAWSKMS, current)
		if err != nil {
			t.Fatal(err)
		}
		return state == RowStale
	}
	sweep := func(w DataKeyWrapper, row []byte) []byte {
		t.Helper()
		if !stale(w, row) {
			return row
		}
		moved, err := RewrapEnvelope(ctx, row, nil, w)
		if err != nil {
			t.Fatal(err)
		}
		if !SameEnvelopeContent(row, moved) || stale(w, moved) {
			t.Fatalf("the rewrap changed the secret, or left it stale (under %q)", rowUnder(t, moved))
		}
		return moved
	}

	// Before: one key, A. A row names A; one sealed before names were
	// written names nothing. Neither is stale: nothing moves.
	onA := awsCell(t, api, "key-a")
	named := sealNamed(t, onA, b)
	unnamed := sealWith(t, onA, b)
	if rowUnder(t, named) != "awskms:key-a" || rowUnder(t, unnamed) != "" {
		t.Fatalf("names %q %q", rowUnder(t, named), rowUnder(t, unnamed))
	}
	if stale(onA, named) || stale(onA, unnamed) {
		t.Fatal("a cell with one key rewraps")
	}
	file, err := WrapServerKey(ctx, onA, bytes.Repeat([]byte{4}, 32), ProviderAWSKMS, "key-a")
	if err != nil || file.KeyVersion() != "awskms:key-a" {
		t.Fatalf("server-key file under %q %v", file.KeyVersion(), err)
	}

	// Step 1: every node lists B and still seals with A. The rows from
	// before the names are moved onto A, named: from here on the count
	// is exact.
	step1 := awsCell(t, api, "key-a", "key-b")
	if stale(step1, named) || !stale(step1, unnamed) || file.StaleRingKeys("awskms:key-a") != 0 {
		t.Fatal("step 1: only the unnamed row is stale")
	}
	unnamed = sweep(step1, unnamed)

	// Step 2: B seals, A only opens. Every row and the file are stale
	// until the sweep moves them, and open meanwhile.
	step2 := awsCell(t, api, "key-b", "key-a")
	for _, row := range [][]byte{named, unnamed} {
		if !stale(step2, row) {
			t.Fatal("step 2: a row under A is not counted")
		}
		if _, err := openRow(step2, row, b); err != nil {
			t.Fatalf("step 2: a row under A does not open: %v", err)
		}
	}
	if n := file.StaleRingKeys("awskms:key-b"); n != 1 {
		t.Fatalf("step 2: the file counts %d stale keys", n)
	}
	named, unnamed = sweep(step2, named), sweep(step2, unnamed)
	moved, err := RewrapRing(ctx, step2, file)
	if err != nil || moved.StaleRingKeys("awskms:key-b") != 0 || moved.KeyVersion() != "awskms:key-b" {
		t.Fatalf("the rewrapped file is under %q (%v)", moved.KeyVersion(), err)
	}

	// Step 4: A is no longer listed and is disabled. What the sweep moved
	// opens with B alone.
	api.Disable("key-a", true)
	onB := awsCell(t, api, "key-b")
	for _, row := range [][]byte{named, unnamed} {
		if plain, err := openRow(onB, row, b); err != nil || string(plain) != `{"env":{"K":"v"}}` {
			t.Fatalf("after the move: %q %v", plain, err)
		}
	}
	if _, err := UnwrapServerKey(ctx, onB, moved); err != nil {
		t.Fatalf("the file after the move: %v", err)
	}
	// What the sweep missed is retired, not revoked: the error the sweep
	// counts as aerolvm_key_rows_retired.
	api.Disable("key-a", false)
	missed := sealNamed(t, onA, b)
	if _, err := openRow(onB, missed, b); !errors.Is(err, ErrKeyVersionRetired) {
		t.Fatalf("a row left under A: %v", err)
	}
}

// oldEnvelope and oldWrappedKeyFile are the two files as a build from
// before #1994 reads them: the same fields with no wrapped_under.
type oldEnvelope struct {
	Version       int      `json:"version"`
	Recipients    []string `json:"recipients,omitempty"`
	SandboxID     string   `json:"sandbox_id,omitempty"`
	IncarnationID string   `json:"incarnation_id,omitempty"`
	Ref           string   `json:"ref,omitempty"`
	RefVersion    int      `json:"ref_version,omitempty"`
	Generation    int64    `json:"generation,omitempty"`
	WrappedKey    []byte   `json:"wrapped_key,omitempty"`
	Payload       []byte   `json:"payload"`
}

type oldRingEntry struct {
	ID      uint32 `json:"id"`
	State   string `json:"state"`
	Wrapped []byte `json:"wrapped,omitempty"`
	Key     []byte `json:"key,omitempty"`
	Check   []byte `json:"check"`
}

type oldWrappedKeyFile struct {
	Format                int            `json:"format"`
	Provider              string         `json:"provider"`
	KeyRef                string         `json:"key_ref,omitempty"`
	Wrapped               []byte         `json:"wrapped"`
	Check                 []byte         `json:"check"`
	MigratedFromPlaintext bool           `json:"migrated_from_plaintext,omitempty"`
	Ring                  []oldRingEntry `json:"ring,omitempty"`
}

// jsonNames lists a struct's JSON field names.
func jsonNames(v any) []string {
	var out []string
	t := reflect.TypeOf(v)
	for i := 0; i < t.NumField(); i++ {
		out = append(out, strings.Split(t.Field(i).Tag.Get("json"), ",")[0])
	}
	return out
}

// TestAWSNamedRowsOpenOnOlderBuilds is the mixed-version rule for the name
// (#1994): it is written from the first seal, so every build that can meet
// a named row must read it. A build from before ignores a field it does
// not know (encoding/json, no strict decoding on these paths), so the name
// needs no cluster gate: an older node opens a named row, and a row it
// writes again just loses the name, which a move then counts as stale and
// moves, and which still opens.
func TestAWSNamedRowsOpenOnOlderBuilds(t *testing.T) {
	// The old structs are the new ones less the name: they stay honest.
	minus := func(names []string) []string {
		var out []string
		for _, n := range names {
			if n != "wrapped_under" {
				out = append(out, n)
			}
		}
		return out
	}
	for _, pair := range [][2]any{{sealedSecretsEnvelope{}, oldEnvelope{}}, {RingEntry{}, oldRingEntry{}}, {WrappedKeyFile{}, oldWrappedKeyFile{}}} {
		if got, want := jsonNames(pair[1]), minus(jsonNames(pair[0])); !reflect.DeepEqual(got, want) {
			t.Fatalf("an older build's %T has %v, want %v", pair[1], got, want)
		}
	}

	ctx := context.Background()
	api := awsKeys(t)
	b := rewrapBinding("sb-3")
	onA := awsCell(t, api, "key-a")
	row := sealNamed(t, onA, b)

	// An older node reads the named row, and opens its data key with the
	// same call as before: the wrapped bytes are KMS's own.
	var old oldEnvelope
	if err := json.Unmarshal(row, &old); err != nil {
		t.Fatalf("an older build does not read a named row: %v", err)
	}
	env, _ := parseEnvelope(row)
	if !bytes.Equal(old.WrappedKey, env.WrappedKey) {
		t.Fatal("the name changed the wrapped bytes")
	}
	// It writes the row again (a peer copy): the name is gone, the
	// secret is the same both ways round, and the row still opens.
	rewritten, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	if rowUnder(t, rewritten) != "" || !SameEnvelopeContent(row, rewritten) || !SameEnvelopeContent(rewritten, row) {
		t.Fatal("a row an older build wrote again is not the same secret")
	}
	if _, err := openRow(onA, rewritten, b); err != nil {
		t.Fatalf("a row an older build wrote again does not open: %v", err)
	}
	// Outside a move it is current; during one it is stale and moves.
	if state, _ := ClassifyRow(rewritten, nil, ProviderAWSKMS, ""); state != RowCurrent {
		t.Fatalf("outside a move: %v", state)
	}
	if state, _ := ClassifyRow(rewritten, nil, ProviderAWSKMS, "awskms:key-a"); state != RowStale {
		t.Fatalf("during a move: %v", state)
	}

	// The server-key file: an older build, and the operator (ringwire),
	// read a named file as the same ring with the same wrapping.
	file, err := WrapServerKey(ctx, onA, bytes.Repeat([]byte{5}, 32), ProviderAWSKMS, "key-a")
	if err != nil {
		t.Fatal(err)
	}
	ring, err := NewRingEntry(ctx, 1, onA)
	if err != nil || ring.WrappedUnder != "awskms:key-a" {
		t.Fatalf("a new ring key names %q (%v)", ring.WrappedUnder, err)
	}
	if err := file.SetEntries(append(file.Entries(), ring)); err != nil {
		t.Fatal(err)
	}
	raw := mustJSON(file)
	if !strings.Contains(string(raw), `"wrapped_under":"awskms:key-a"`) {
		t.Fatalf("the file does not name its key: %s", raw)
	}
	var oldFile oldWrappedKeyFile
	if err := json.Unmarshal(raw, &oldFile); err != nil || !bytes.Equal(oldFile.Wrapped, file.Wrapped) || len(oldFile.Ring) != 2 {
		t.Fatalf("an older build reads the named file as %+v (%v)", oldFile, err)
	}
	unnamedRaw, _ := json.Marshal(oldFile)
	got, err := ringwire.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	want, err := ringwire.Parse(unnamedRaw)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("ringwire reads the named file as %+v, the unnamed one as %+v (%v)", got, want, err)
	}
	// The file an older build wrote again is stale during a move, and the
	// rewrap names it.
	back, err := ParseWrappedKeyFile(unnamedRaw, "wrapped")
	if err != nil {
		t.Fatal(err)
	}
	if back.KeyVersion() != "" || back.StaleRingKeys("awskms:key-a") != 2 {
		t.Fatalf("the unnamed file is under %q with %d stale keys", back.KeyVersion(), back.StaleRingKeys("awskms:key-a"))
	}
	named, err := RewrapRing(ctx, onA, back)
	if err != nil || named.StaleRingKeys("awskms:key-a") != 0 {
		t.Fatalf("the rewrap left %d stale keys (%v)", named.StaleRingKeys("awskms:key-a"), err)
	}
	// A retired key keeps no name, as it keeps no wrapped bytes, and the
	// promoted key's name is the file's.
	promoted, from, _, err := PromoteRingKey(named.Entries())
	if err != nil {
		t.Fatal(err)
	}
	entries, err := RetireRingKey(promoted, from)
	if err != nil {
		t.Fatal(err)
	}
	if err := named.SetEntries(entries); err != nil || named.KeyVersion() != "awskms:key-a" {
		t.Fatalf("the promoted file is under %q (%v)", named.KeyVersion(), err)
	}
	for _, e := range named.Entries() {
		if e.State == RingStateRetired && (e.WrappedUnder != "" || len(e.Wrapped) != 0) {
			t.Fatalf("a retired key keeps %q", e.WrappedUnder)
		}
	}
}

// The fake answers the way AWSKMS depends on: an error type per case, as
// the KMS API gives them, so the classification under test is the real one.
func TestFakeAWSKMSAPIAnswersLikeKMS(t *testing.T) {
	ctx := context.Background()
	api := awsKeys(t)
	encCtx := map[string]string{"ref": "r"}
	out, err := api.Encrypt(ctx, &kms.EncryptInput{KeyId: aws.String("key-a"), Plaintext: []byte("dek"), EncryptionContext: encCtx})
	if err != nil || aws.ToString(out.KeyId) != FakeAWSKeyARN("key-a") {
		t.Fatalf("Encrypt = %v %v", out, err)
	}
	blob := out.CiphertextBlob
	var (
		invalid   *types.InvalidCiphertextException
		notFound  *types.NotFoundException
		incorrect *types.IncorrectKeyException
	)
	for _, tc := range []struct {
		name string
		in   kms.DecryptInput
		want any
	}{
		{"not a ciphertext", kms.DecryptInput{CiphertextBlob: []byte("junk")}, &invalid},
		{"under a key that does not exist", kms.DecryptInput{CiphertextBlob: append([]byte(fakeKMSBlob+FakeAWSKeyARN("none")+"\x00"), blob...)}, &invalid},
		{"cut short", kms.DecryptInput{CiphertextBlob: blob[:len(fakeKMSBlob)+len(FakeAWSKeyARN("key-a"))+3]}, &invalid},
		{"another encryption context", kms.DecryptInput{CiphertextBlob: blob, EncryptionContext: map[string]string{"ref": "other"}}, &invalid},
		{"told a key that does not exist", kms.DecryptInput{CiphertextBlob: blob, KeyId: aws.String("alias/none"), EncryptionContext: encCtx}, &notFound},
		{"told another key", kms.DecryptInput{CiphertextBlob: blob, KeyId: aws.String("key-b"), EncryptionContext: encCtx}, &incorrect},
	} {
		in := tc.in
		if _, err := api.Decrypt(ctx, &in); err == nil || !errors.As(err, tc.want) {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
	// Told no key, KMS finds it in the ciphertext.
	if got, err := api.Decrypt(ctx, &kms.DecryptInput{CiphertextBlob: blob, EncryptionContext: encCtx}); err != nil || string(got.Plaintext) != "dek" {
		t.Fatalf("Decrypt with no key named = %v %v", got, err)
	}
	if _, err := api.Encrypt(ctx, &kms.EncryptInput{KeyId: aws.String("key-none"), Plaintext: []byte("dek")}); !errors.As(err, &notFound) {
		t.Fatalf("Encrypt under no key = %v", err)
	}
	api.Disable("key-a", true)
	d, err := api.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: aws.String("key-a")})
	if err != nil || d.KeyMetadata.KeyState != types.KeyStateDisabled || aws.ToString(d.KeyMetadata.KeyId) != "key-a" {
		t.Fatalf("DescribeKey of a disabled key = %+v %v", d, err)
	}
	if _, err := api.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: aws.String("key-none")}); !errors.As(err, &notFound) {
		t.Fatalf("DescribeKey of no key = %v", err)
	}
}
