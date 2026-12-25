package cluster

import (
	"bytes"
	"encoding/gob"
	"io"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/hashicorp/raft"
)

// P3-20: the names a signed token record and the sign-in state are stored
// under, in the log (JSON) and in a snapshot (gob, which goes by Go field
// name). A rename fails nothing at once: both decode a name they do not
// know as nothing. A server that replays or restores after one would drop
// every token's signature (the data nodes then refuse every token) or the
// current sign-in file, without a word. Each test below holds the names
// as this build writes them; a rename fails here.

// storedNamesLog is a signed token, then each kind of sign-in entry, as a
// server of this build writes them to the log: a proposal and its
// approval, a Helm approval (with the base's hash), two proposals and the
// approval of one, and the sweep's withdraw (if_expired), which keeps the
// other since it has not expired. A rename of any name these use fails a
// replay, or leaves another state than the one checked below.
var storedNamesLog = []string{
	// The active version is this build's, so every gate the entries below
	// need is open. It moves with the build: a gate renumbered at a merge
	// needs no edit here.
	`{"op":48,"active_version":{"fv":` + strconv.Itoa(fsmOpsVersion) + `,"expect_fv":0}}`,
	`{"op":31,"api_token":{"id":"tok_aaaaaaaaaaaa","name":"ci","role":"runner","owner_ref":"team:payments",` +
		`"created_by":"oidc:corp:alice","created_at":"2026-01-01T00:00:00Z","expires_at":"2026-03-01T00:00:00Z",` +
		`"secret_hash":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","signed":"Y3VzdG9tZXIgc2lnbmF0dXJl"}}`,
	`{"op":60,"stamp_unix_nano":3600000000000000,"signin_proposal":{"id":"p1","base_version":0,"content":"ZmlsZS1wMQ==","proposer":"console:alice"}}`,
	// content_sha256 is SHA-256 of "file-p1".
	`{"op":61,"stamp_unix_nano":3600000000000001,"signin_approve":{"proposal_id":"p1","version":1,` +
		`"content_sha256":"M9a7wnJDWIn4j3XKjAq57fu7afFwjL4MUbNKnnBv/s0=","approval":"c2lnLTE="}}`,
	// A Helm approval of "file-h2" on top of "file-p1": base_sha256 is
	// SHA-256 of "file-p1", content_sha256 of "file-h2".
	`{"op":61,"stamp_unix_nano":3600000000000002,"signin_approve":{"version":2,"content":"ZmlsZS1oMg==",` +
		`"base_sha256":"M9a7wnJDWIn4j3XKjAq57fu7afFwjL4MUbNKnnBv/s0=",` +
		`"content_sha256":"YDTELLkz35A5ccQ5v6qCM9UBwsloZ6HA+H6GAQynqeM=","approval":"c2lnLWgy"}}`,
	`{"op":60,"stamp_unix_nano":3600000000000003,"signin_proposal":{"id":"p2","base_version":2,"content":"ZmlsZS1wMg==","proposer":"console:bob"}}`,
	`{"op":60,"stamp_unix_nano":3600000000000004,"signin_proposal":{"id":"p3","base_version":2,"content":"ZmlsZS1wMw==","proposer":"console:carol"}}`,
	// base_sha256 is SHA-256 of "file-h2", content_sha256 of "file-p3".
	`{"op":61,"stamp_unix_nano":3600000000000005,"signin_approve":{"proposal_id":"p3","version":3,` +
		`"base_sha256":"YDTELLkz35A5ccQ5v6qCM9UBwsloZ6HA+H6GAQynqeM=",` +
		`"content_sha256":"CACgnXJsfCXFHbLWH0XKfKKrykoAHQTW3zr5bAC7v0E=","approval":"c2lnLTM="}}`,
	// The sweep's withdraw: it drops only expired proposals, so p2 stays.
	`{"op":60,"stamp_unix_nano":3600000000000006,"signin_proposal":{"id":"p2","withdraw":true,"if_expired":true}}`,
}

// storedNamesFSM replays storedNamesLog into a new FSM.
func storedNamesFSM(t *testing.T) *placementFSM {
	t.Helper()
	f := newPlacementFSM()
	for i, entry := range storedNamesLog {
		if err, _ := f.Apply(&raft.Log{Index: uint64(i + 1), Data: []byte(entry)}).(error); err != nil {
			t.Fatalf("entry %d: %v", i+1, err)
		}
	}
	return f
}

// The log: a replay of entries this build wrote keeps the signature and
// every sign-in field.
func TestStoredNamesInTheLog(t *testing.T) {
	f := storedNamesFSM(t)
	rec, ok := f.apiTokens().lookup("tok_aaaaaaaaaaaa")
	if !ok || string(rec.Signed) != "customer signature" || rec.CreatedBy != "oidc:corp:alice" {
		t.Fatalf("the token after a replay = %+v %v", rec, ok)
	}
	st := f.signInView()
	cur := st.Current
	if cur == nil || cur.Version != 3 || string(cur.Content) != "file-p3" || string(cur.Approval) != "sig-3" ||
		cur.ProposalID != "p3" || cur.AppliedUnixNano != 3600000000000005 || !bytes.Equal(cur.ContentSHA256, sha([]byte("file-p3"))) {
		t.Fatalf("the current file after a replay = %+v", cur)
	}
	if len(st.Proposals) != 1 {
		t.Fatalf("proposals after a replay = %+v", st.Proposals)
	}
	if p := st.Proposals[0]; p.ID != "p2" || p.BaseVersion != 2 || string(p.Content) != "file-p2" || p.Proposer != "console:bob" ||
		p.CreatedUnixNano != 3600000000000003 || p.ExpiresUnixNano != 3600000000000003+int64(SignInProposalTTL) ||
		!bytes.Equal(p.ContentSHA256, sha([]byte("file-p2"))) {
		t.Fatalf("the proposal after a replay = %+v", p)
	}
}

// storedNamesSnapshot is the part of fsmSnapshotPayload these names live
// in, with the Go field names this build writes. Gob matches by name, so
// it reads what this build writes and this build reads what it writes.
type storedNamesSnapshot struct {
	Version   uint64
	APITokens []struct {
		ID, Name, Role, OwnerRef, CreatedBy string
		CreatedAt, ExpiresAt                time.Time
		SecretHash, Signed                  []byte
		Version                             uint64
	}
	SignIn *struct {
		Current *struct {
			Version                          uint64
			Content, ContentSHA256, Approval []byte
			ProposalID                       string
			AppliedUnixNano                  int64
		}
		Proposals []struct {
			ID                               string
			BaseVersion                      uint64
			Content, ContentSHA256           []byte
			Proposer                         string
			CreatedUnixNano, ExpiresUnixNano int64
		}
	}
}

// A snapshot: this build's snapshot holds every field under these names,
// and a snapshot written under them restores whole.
func TestStoredNamesInASnapshot(t *testing.T) {
	f := storedNamesFSM(t)
	var held storedNamesSnapshot
	if err := gob.NewDecoder(bytes.NewReader(gwKeysSnapshot(t, f))).Decode(&held); err != nil {
		t.Fatal(err)
	}
	if len(held.APITokens) != 1 || string(held.APITokens[0].Signed) != "customer signature" || held.APITokens[0].Role != "runner" {
		t.Fatalf("the snapshot's tokens under these names = %+v", held.APITokens)
	}
	if held.SignIn == nil || held.SignIn.Current == nil || string(held.SignIn.Current.Approval) != "sig-3" ||
		len(held.SignIn.Proposals) != 1 || held.SignIn.Proposals[0].Proposer != "console:bob" {
		t.Fatalf("the snapshot's sign-in state under these names = %+v", held.SignIn)
	}

	var raw bytes.Buffer
	if err := gob.NewEncoder(&raw).Encode(held); err != nil {
		t.Fatal(err)
	}
	restored := newPlacementFSM()
	if err := restored.Restore(io.NopCloser(&raw)); err != nil {
		t.Fatal(err)
	}
	want, _ := f.apiTokens().lookup("tok_aaaaaaaaaaaa")
	if got, ok := restored.apiTokens().lookup("tok_aaaaaaaaaaaa"); !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("the token restored from these names = %+v, want %+v", got, want)
	}
	if got, want := restored.signInView(), f.signInView(); !reflect.DeepEqual(got, want) {
		t.Fatalf("the sign-in state restored from these names = %+v, want %+v", got, want)
	}
}
