package identity

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// approvedDoc is a valid identity file; extra lines go under its issuer.
func approvedDoc(display string, extra ...string) []byte {
	return []byte("version: 1\nissuers:\n  - name: corp\n    display_name: " + display +
		"\n    url: https://idp.example.com\n    audiences: [cli]\n    clients: {cli: cli}\n" + strings.Join(extra, ""))
}

// approve signs the approval of content as version, made against base
// (whose bytes are baseContent; nil for base 0).
func approve(t *testing.T, key ed25519.PrivateKey, src SignInSource, cell string, base uint64, baseContent []byte, version uint64, content []byte) []byte {
	t.Helper()
	a := SignInApproval{
		Source:        src,
		Cell:          cell,
		BaseVersion:   base,
		Version:       version,
		ContentSHA256: sha256.Sum256(content),
		Approver:      "oidc:corp:admin@example.com",
		ApprovedAt:    time.Unix(1_800_000_000, 0),
	}
	if src == SignInFromConsole {
		a.ProposalID = "sip_1"
	}
	if base > 0 {
		a.BaseSHA256 = sha256.Sum256(baseContent)
	}
	signed, err := SignSignInApproval(key, a)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func approvalRefusedCount(reason string) int64 {
	if v, ok := approvalRefused.Get(reason).(interface{ Value() int64 }); ok {
		return v.Value()
	}
	return 0
}

// approvedRig is a data node's check: keys that hold key, for testCell.
type approvedRig struct {
	key   ed25519.PrivateKey
	keys  *fakeRecordKeys
	files *ApprovedFiles
	logs  *bytes.Buffer
}

func newApprovedRig(t *testing.T, floor func() (ApprovedFloor, bool)) *approvedRig {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	r := &approvedRig{key: key, keys: &fakeRecordKeys{cells: []string{testCell}}, logs: &bytes.Buffer{}}
	r.keys.setKeys(t, 1, pub)
	r.files = NewApprovedFiles(r.keys, floor, slog.New(slog.NewTextHandler(r.logs, nil)))
	return r
}

// file is version of content, approved by the rig's key for its cell.
func (r *approvedRig) file(t *testing.T, src SignInSource, base uint64, baseContent []byte, version uint64, content []byte) ApprovedFile {
	t.Helper()
	return ApprovedFile{Version: version, Content: content, Approval: approve(t, r.key, src, testCell, base, baseContent, version, content)}
}

// hold makes the rig hold version of content, approved from base 0 when
// version is 1, else as a version whose base it does not hold.
func (r *approvedRig) hold(t *testing.T, version uint64, content []byte) {
	t.Helper()
	base, baseContent := version-1, []byte("an older version")
	if version == 1 {
		baseContent = nil
	}
	if cfg, _, err := r.files.Offer(r.file(t, SignInFromHelm, base, baseContent, version, content), nil); err != nil || cfg == nil {
		t.Fatalf("hold version %d: %v", version, err)
	}
}

// A version is used only when every rule holds; each broken rule is
// refused with its own reason, counted, and the version held before stays.
func TestApprovedFilesRefuse(t *testing.T) {
	v1, v2, v3 := approvedDoc("One"), approvedDoc("Two"), approvedDoc("Three")
	withJWKS := approvedDoc("Keys", "    jwks_file: /etc/aerolvm/identity/jwks.json\n")
	otherJWKS := approvedDoc("Keys", "    jwks_file: /etc/aerolvm/identity/other.json\n")
	helmBase, err := Parse(withJWKS)
	if err != nil {
		t.Fatal(err)
	}
	stranger := func(t *testing.T) ed25519.PrivateKey {
		_, k, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	for _, tc := range []struct {
		name string
		// floor is a gateway's Secret floor; nil on a worker.
		floor func() (ApprovedFloor, bool)
		// held is the version the node holds first (0 for none), of v2.
		held uint64
		base *Config
		// offer makes the version offered.
		offer func(t *testing.T, r *approvedRig) ApprovedFile
		// reason is the refusal, "" for a version used.
		reason string
	}{
		{name: "a console version 1 on the Helm file", offer: func(t *testing.T, r *approvedRig) ApprovedFile {
			return r.file(t, SignInFromConsole, 0, nil, 1, v1)
		}},
		{name: "the next version on the one held", held: 2, offer: func(t *testing.T, r *approvedRig) ApprovedFile {
			return r.file(t, SignInFromConsole, 2, v2, 3, v3)
		}},
		{name: "a version whose base the node never held", held: 2, offer: func(t *testing.T, r *approvedRig) ApprovedFile {
			return r.file(t, SignInFromConsole, 4, []byte("version 4 it never saw"), 5, withJWKS)
		}},
		{name: "signed by a key the node does not hold", reason: ApprovalRefusedUnknownKey, offer: func(t *testing.T, r *approvedRig) ApprovedFile {
			return ApprovedFile{Version: 1, Content: v1, Approval: approve(t, stranger(t), SignInFromConsole, testCell, 0, nil, 1, v1)}
		}},
		{name: "a signature that does not check", reason: ApprovalRefusedSignature, offer: func(t *testing.T, r *approvedRig) ApprovedFile {
			f := r.file(t, SignInFromConsole, 0, nil, 1, v1)
			f.Approval[len(f.Approval)-1] ^= 1
			return f
		}},
		{name: "made for another cell", reason: ApprovalRefusedOtherCell, offer: func(t *testing.T, r *approvedRig) ApprovedFile {
			return ApprovedFile{Version: 1, Content: v1, Approval: approve(t, r.key, SignInFromConsole, "sha256:"+strings.Repeat("0d", 32), 0, nil, 1, v1)}
		}},
		{name: "served as another version", reason: ApprovalRefusedVersion, offer: func(t *testing.T, r *approvedRig) ApprovedFile {
			f := r.file(t, SignInFromConsole, 0, nil, 1, v1)
			f.Version = 2
			return f
		}},
		{name: "bytes other than the ones approved", reason: ApprovalRefusedHash, offer: func(t *testing.T, r *approvedRig) ApprovedFile {
			f := r.file(t, SignInFromConsole, 0, nil, 1, v1)
			f.Content = v2
			return f
		}},
		{name: "older than the version held", held: 2, reason: ApprovalRefusedOlder, offer: func(t *testing.T, r *approvedRig) ApprovedFile {
			return r.file(t, SignInFromConsole, 0, nil, 1, v1)
		}},
		{name: "the version held, with other bytes", held: 2, reason: ApprovalRefusedOlder, offer: func(t *testing.T, r *approvedRig) ApprovedFile {
			return r.file(t, SignInFromConsole, 1, v1, 2, v3)
		}},
		{name: "below the gateways' floor", reason: ApprovalRefusedBelowFloor,
			floor: func() (ApprovedFloor, bool) { return ApprovedFloor{Version: 3}, true },
			offer: func(t *testing.T, r *approvedRig) ApprovedFile {
				return r.file(t, SignInFromConsole, 0, nil, 1, v1)
			}},
		{name: "at the floor, with other bytes", reason: ApprovalRefusedFloorHash,
			floor: func() (ApprovedFloor, bool) {
				h := sha256.Sum256(v2)
				return ApprovedFloor{Version: 1, ContentSHA256: h[:]}, true
			},
			offer: func(t *testing.T, r *approvedRig) ApprovedFile {
				return r.file(t, SignInFromConsole, 0, nil, 1, v1)
			}},
		{name: "at the floor, its bytes", floor: func() (ApprovedFloor, bool) {
			h := sha256.Sum256(v1)
			return ApprovedFloor{Version: 1, ContentSHA256: h[:]}, true
		}, offer: func(t *testing.T, r *approvedRig) ApprovedFile {
			return r.file(t, SignInFromConsole, 0, nil, 1, v1)
		}},
		{name: "a gateway that never read its Secret", reason: ApprovalRefusedNoFloor,
			floor: func() (ApprovedFloor, bool) { return ApprovedFloor{}, false },
			offer: func(t *testing.T, r *approvedRig) ApprovedFile {
				return r.file(t, SignInFromConsole, 0, nil, 1, v1)
			}},
		{name: "made against another version 2 than the one held", held: 2, reason: ApprovalRefusedBase, offer: func(t *testing.T, r *approvedRig) ApprovedFile {
			return r.file(t, SignInFromConsole, 2, []byte("another version 2"), 3, v3)
		}},
		{name: "bytes that do not parse", reason: ApprovalRefusedParse, offer: func(t *testing.T, r *approvedRig) ApprovedFile {
			return r.file(t, SignInFromConsole, 0, nil, 1, []byte("version: 9\n"))
		}},
		{name: "a console version that adds a jwks_file", reason: ApprovalRefusedJWKSFile, offer: func(t *testing.T, r *approvedRig) ApprovedFile {
			return r.file(t, SignInFromConsole, 0, nil, 1, withJWKS)
		}},
		{name: "a console version that adds a jwks_file to the held one", held: 2, reason: ApprovalRefusedJWKSFile, offer: func(t *testing.T, r *approvedRig) ApprovedFile {
			return r.file(t, SignInFromConsole, 2, v2, 3, withJWKS)
		}},
		{name: "a console version that moves the Helm file's jwks_file", base: helmBase, reason: ApprovalRefusedJWKSFile, offer: func(t *testing.T, r *approvedRig) ApprovedFile {
			return r.file(t, SignInFromConsole, 0, nil, 1, otherJWKS)
		}},
		{name: "a console version that keeps the Helm file's jwks_file", base: helmBase, offer: func(t *testing.T, r *approvedRig) ApprovedFile {
			return r.file(t, SignInFromConsole, 0, nil, 1, withJWKS)
		}},
		{name: "a Helm version that adds a jwks_file", offer: func(t *testing.T, r *approvedRig) ApprovedFile {
			return r.file(t, SignInFromHelm, 0, nil, 1, withJWKS)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newApprovedRig(t, tc.floor)
			if tc.held > 0 {
				r.files = NewApprovedFiles(r.keys, nil, slog.New(slog.NewTextHandler(r.logs, nil)))
				r.hold(t, tc.held, v2)
				r.files.floor = tc.floor
			}
			f := tc.offer(t, r)
			before := approvalRefusedCount(tc.reason)
			cfg, ap, err := r.files.Offer(f, tc.base)
			if tc.reason == "" {
				if err != nil || cfg == nil || ap.Version != f.Version || r.files.HeldVersion() != f.Version {
					t.Fatalf("Offer = %v, %+v, %v; held %d", cfg, ap, err, r.files.HeldVersion())
				}
				held, _, ok := r.files.Held()
				if !ok || !bytes.Equal(held.Content, f.Content) || !bytes.Equal(held.Approval, f.Approval) {
					t.Fatalf("Held = %+v, %v", held, ok)
				}
				return
			}
			if err == nil || cfg != nil {
				t.Fatalf("Offer = %v, %v; want refused (%s)", cfg, err, tc.reason)
			}
			if r.files.HeldVersion() != tc.held {
				t.Fatalf("held %d after a refusal, want %d", r.files.HeldVersion(), tc.held)
			}
			if got := approvalRefusedCount(tc.reason) - before; got != 1 {
				t.Fatalf("%s counted %d times", tc.reason, got)
			}
			if !strings.Contains(r.logs.String(), "reason="+tc.reason) {
				t.Fatalf("no log line names %s:\n%s", tc.reason, r.logs.String())
			}
		})
	}
}

// What the node could not check yet is refused as such, and logged as
// such, never as a bad file; the key feed is read once first.
func TestApprovedFilesCannotCheckYet(t *testing.T) {
	v1 := approvedDoc("One")
	t.Run("no keys", func(t *testing.T) {
		r := newApprovedRig(t, nil)
		f := r.file(t, SignInFromConsole, 0, nil, 1, v1)
		r.keys.have = false
		if _, _, err := r.files.Offer(f, nil); !errors.Is(err, errNoApprovalKeys) {
			t.Fatalf("Offer = %v, want errNoApprovalKeys", err)
		}
		if r.keys.refreshes != 1 || !strings.Contains(r.logs.String(), "could not check") {
			t.Fatalf("refreshes %d, logs:\n%s", r.keys.refreshes, r.logs.String())
		}
	})
	t.Run("keys that a read brings", func(t *testing.T) {
		r := newApprovedRig(t, nil)
		f := r.file(t, SignInFromConsole, 0, nil, 1, v1)
		pub := r.key.Public()
		r.keys.have, r.keys.next = false, []crypto.PublicKey{pub}
		if cfg, _, err := r.files.Offer(f, nil); err != nil || cfg == nil {
			t.Fatalf("Offer = %v, %v", cfg, err)
		}
	})
	t.Run("a key a read brings", func(t *testing.T) {
		r := newApprovedRig(t, nil)
		_, other, _ := ed25519.GenerateKey(nil)
		r.keys.next = []crypto.PublicKey{r.key.Public(), other.Public()}
		f := ApprovedFile{Version: 1, Content: v1, Approval: approve(t, other, SignInFromConsole, testCell, 0, nil, 1, v1)}
		if cfg, _, err := r.files.Offer(f, nil); err != nil || cfg == nil || r.keys.refreshes != 1 {
			t.Fatalf("Offer = %v, %v; refreshes %d", cfg, err, r.keys.refreshes)
		}
	})
	t.Run("no cell", func(t *testing.T) {
		r := newApprovedRig(t, nil)
		r.keys.cells = nil
		before := approvalRefusedCount(ApprovalRefusedNoCell)
		if _, _, err := r.files.Offer(r.file(t, SignInFromConsole, 0, nil, 1, v1), nil); err == nil {
			t.Fatal("a node with no cell id took a version")
		}
		if approvalRefusedCount(ApprovalRefusedNoCell) != before+1 {
			t.Fatal("no_cell not counted")
		}
	})
	t.Run("either cell during a CA rotation", func(t *testing.T) {
		r := newApprovedRig(t, nil)
		r.keys.cells = []string{"sha256:" + strings.Repeat("0e", 32), testCell}
		if cfg, _, err := r.files.Offer(r.file(t, SignInFromConsole, 0, nil, 1, v1), nil); err != nil || cfg == nil {
			t.Fatalf("Offer = %v, %v", cfg, err)
		}
	})
}

// The same version again changes nothing and refuses nothing; a nil
// check, or an offer with no approval, takes nothing; a bad version is
// logged once however often it is served.
func TestApprovedFilesQuiet(t *testing.T) {
	v1 := approvedDoc("One")
	if NewApprovedFiles(nil, nil, nil) != nil {
		t.Fatal("a check with no keys")
	}
	var none *ApprovedFiles
	if cfg, _, err := none.Offer(ApprovedFile{Version: 1, Content: v1, Approval: []byte{1}}, nil); cfg != nil || err != nil {
		t.Fatalf("nil check took %v, %v", cfg, err)
	}
	if _, _, ok := none.Held(); ok || none.HeldVersion() != 0 {
		t.Fatal("nil check holds a version")
	}
	r := newApprovedRig(t, nil)
	if cfg, _, err := r.files.Offer(ApprovedFile{Version: 1, Content: v1}, nil); cfg != nil || err != nil {
		t.Fatalf("an offer with no approval: %v, %v", cfg, err)
	}
	if _, _, ok := r.files.Held(); ok {
		t.Fatal("holds a version before any passed")
	}
	f := r.file(t, SignInFromConsole, 0, nil, 1, v1)
	if cfg, _, err := r.files.Offer(f, nil); err != nil || cfg == nil {
		t.Fatalf("first offer: %v, %v", cfg, err)
	}
	before := approvalRefusedCount(ApprovalRefusedOlder)
	for range 3 {
		if cfg, _, err := r.files.Offer(f, nil); cfg != nil || err != nil {
			t.Fatalf("the same version again: %v, %v", cfg, err)
		}
	}
	if approvalRefusedCount(ApprovalRefusedOlder) != before {
		t.Fatal("the version held, served again, was counted as refused")
	}
	bad := r.file(t, SignInFromConsole, 1, v1, 2, []byte("version: 9\n"))
	r.logs.Reset()
	for range 3 {
		if _, _, err := r.files.Offer(bad, nil); err == nil {
			t.Fatal("a file that does not parse was used")
		}
	}
	if n := strings.Count(r.logs.String(), "reason=parse"); n != 1 {
		t.Fatalf("a bad version served three times was logged %d times", n)
	}
	// The memo is bounded: past it, it starts over.
	for i := range maxRefusalMemo + 1 {
		r.files.refuse(uint64(100+i), [32]byte{}, ApprovalRefusedParse, errors.New("x"))
	}
	if len(r.files.refused) > maxRefusalMemo {
		t.Fatalf("the memo holds %d versions", len(r.files.refused))
	}
}

// Two offers at once: one checked against what was held before the other
// held a higher version never takes the node back. The first offer's
// check waits inside its floor read while the second holds version 3;
// the first, version 2, then passes its check and is dropped.
func TestApprovedFilesNeverGoBack(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var calls int
	var mu sync.Mutex
	floor := func() (ApprovedFloor, bool) {
		mu.Lock()
		calls++
		first := calls == 1
		mu.Unlock()
		if first {
			close(entered)
			<-release
		}
		return ApprovedFloor{}, true
	}
	r := newApprovedRig(t, floor)
	v1, v2, v3 := approvedDoc("One"), approvedDoc("Two"), approvedDoc("Three")
	type result struct {
		cfg *Config
		err error
	}
	f2, f3 := r.file(t, SignInFromHelm, 1, v1, 2, v2), r.file(t, SignInFromHelm, 2, v2, 3, v3)
	done := make(chan result, 1)
	go func() {
		cfg, _, err := r.files.Offer(f2, nil)
		done <- result{cfg, err}
	}()
	<-entered
	cfg, _, err := r.files.Offer(f3, nil)
	close(release)
	if err != nil || cfg == nil {
		t.Fatalf("version 3: %v", err)
	}
	got := <-done
	if got.cfg != nil || got.err != nil || r.files.HeldVersion() != 3 {
		t.Fatalf("version 2 after version 3 was held: cfg %v, err %v, held %d", got.cfg != nil, got.err, r.files.HeldVersion())
	}
}

func TestJWKSFileChanges(t *testing.T) {
	parse := func(t *testing.T, b []byte) *Config {
		t.Helper()
		c, err := Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	plain := approvedDoc("A")
	keys := approvedDoc("A", "    jwks_file: /k/a.json\n")
	moved := approvedDoc("A", "    jwks_file: /k/b.json\n")
	otherURL := []byte(strings.Replace(string(keys), "idp.example.com", "idp2.example.com", 1))
	for _, tc := range []struct {
		name       string
		prev, next []byte
		want       []string
	}{
		{"none either side", plain, plain, nil},
		{"added", plain, keys, []string{"corp"}},
		{"kept", keys, keys, nil},
		{"moved", keys, moved, []string{"corp"}},
		{"another url", keys, otherURL, []string{"corp"}},
		{"dropped", keys, plain, nil},
		{"no previous file", nil, keys, []string{"corp"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var prev *Config
			if tc.prev != nil {
				prev = parse(t, tc.prev)
			}
			if got := JWKSFileChanges(prev, parse(t, tc.next)); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("JWKSFileChanges = %v, want %v", got, tc.want)
			}
		})
	}
	if JWKSFileChanges(nil, nil) != nil {
		t.Fatal("no next file named a change")
	}
}
