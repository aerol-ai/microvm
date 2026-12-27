package gatewaysigner

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/pkg/identitywire"
	"github.com/aerol-ai/microvm/pkg/signing"
)

// The revoked-token list a signer gateway serves to the data plane
// (plans/managed-sandbox-plane.md Phase 4i). The list lives in the Secret,
// and every data node keeps the union of the lists it has read, so a token
// the customer revoked stays refused even while the cell, which Aerol
// runs, still serves its record.
//
// The list has its own version (State.RevokedLog): each write that adds to
// it makes the next one, and no other write moves it. So a Secret write
// that revokes nothing (a token create, a key rotation) sends nothing, and
// a revoke sends about what it added. A reader names the version it holds
// (a RevokedMark), and the gateway answers:
//
//	the reader holds the head    nothing
//	the reader's mark is in      the tokens added after it, as the
//	the log                      changes from that mark to the head
//	any other mark, or none      the full list at the head
//
// A prune sends nothing either: a reader drops each token at its expiry
// by its own clock, so a removal carries nothing it needs.
//
// Every list the gateway sends is signed by its root (RootKey). A node that
// only claims to be a gateway must not be able to move a reader to a mark
// it never got the tokens for: the reader then asks only for what came
// after that mark, and every revocation before it would stay hidden. The
// signature covers both marks and a hash of the tokens sent:
//
//	format      1 byte: 2
//	kind        1 byte: 0 the full list, 1 changes
//	from        16 bytes: version and tag, each 8 bytes big-endian;
//	            zero for the full list
//	to          16 bytes: the head's version and tag
//	list hash   32 bytes: SHA-256 over the ids in byte order, each as a
//	            1-byte length, the id, and its expiry as 8 bytes
//	            big-endian
//
// A reader takes changes only from the mark it asked with. A replayed
// older answer moves it back to an older mark, so it asks for more next
// time, never less.

// revokedFormat is the signed payload's first byte.
const revokedFormat byte = 2

// The payload's kinds.
const (
	revokedFull    byte = 0
	revokedChanges byte = 1
)

// revokedPayloadLen is the payload's length.
const revokedPayloadLen = 2 + 16 + 16 + sha256.Size

// maxRevokedSignatures bounds the signatures a signer keeps for one
// Secret generation: the full list, and changes from the few marks
// readers hold. Readers poll each minute, so nearly all hold the head or
// the change before it.
const maxRevokedSignatures = 16

// ErrRevokedListMismatch is a good signature over another list or other
// marks than the ones sent with it.
var ErrRevokedListMismatch = errors.New("gateway signer: revoked list differs from what was signed")

// RevokedAnswer is what a signed revoked list says it is: the full list at
// To, or the tokens added from From to To.
type RevokedAnswer struct {
	Full     bool
	From, To RevokedMark
}

// RevokedList is a signer gateway's answer to one reader: the tokens, and
// the root's signature over them and the RevokedAnswer. Signed is nil
// when the reader holds the head already, and nothing is sent.
type RevokedList struct {
	RevokedAnswer
	Revoked map[string]int64
	Signed  []byte
}

// String is the mark as cluster.RevokedMarkParam carries it.
func (m RevokedMark) String() string {
	return strconv.FormatUint(m.Version, 10) + "." + strconv.FormatUint(m.Tag, 10)
}

// ParseRevokedMark reads a mark in String's form.
func ParseRevokedMark(s string) (RevokedMark, error) {
	v, t, ok := strings.Cut(s, ".")
	version, err1 := strconv.ParseUint(v, 10, 64)
	tag, err2 := strconv.ParseUint(t, 10, 64)
	if !ok || err1 != nil || err2 != nil {
		return RevokedMark{}, fmt.Errorf("gateway signer: revoked list mark %q is not <version>.<tag>", s)
	}
	return RevokedMark{Version: version, Tag: tag}, nil
}

// SignRevoked signs list as answer a with root, the gateways' root
// (RootKey). It refuses a list or marks no state could hold.
func SignRevoked(root crypto.Signer, a RevokedAnswer, list map[string]int64) ([]byte, error) {
	p, err := revokedPayload(a, list)
	if err != nil {
		return nil, err
	}
	return signing.Sign(root, signing.KindRevokedTokens, p)
}

// VerifyRevoked checks that signed is the gateways' root's signature over
// list and returns the answer it names. roots holds the root public keys
// this node pins (RootMap).
func VerifyRevoked(roots signing.KeySet, list map[string]int64, signed []byte) (RevokedAnswer, error) {
	got, _, err := signing.Verify(roots, signing.KindRevokedTokens, signed)
	if err != nil {
		return RevokedAnswer{}, fmt.Errorf("gateway signer: revoked list: %w", err)
	}
	if len(got) != revokedPayloadLen || got[0] != revokedFormat || got[1] > revokedChanges {
		return RevokedAnswer{}, ErrRevokedListMismatch
	}
	mark := func(b []byte) RevokedMark {
		return RevokedMark{Version: binary.BigEndian.Uint64(b), Tag: binary.BigEndian.Uint64(b[8:])}
	}
	a := RevokedAnswer{Full: got[1] == revokedFull, From: mark(got[2:18]), To: mark(got[18:34])}
	want, err := revokedPayload(a, list)
	if err != nil {
		return RevokedAnswer{}, fmt.Errorf("%w: %w", ErrRevokedListMismatch, err)
	}
	if !bytes.Equal(got, want) {
		return RevokedAnswer{}, ErrRevokedListMismatch
	}
	return a, nil
}

// revokedPayload is list's signed bytes as answer a. The full list starts
// from no mark. Changes start from a logged change, which has a version
// and a tag, and end at a later one.
func revokedPayload(a RevokedAnswer, list map[string]int64) ([]byte, error) {
	kind := revokedFull
	switch {
	case a.Full && a.From != (RevokedMark{}):
		return nil, fmt.Errorf("%w: a full revoked list from mark %v", ErrInvalid, a.From)
	case !a.Full && (a.From.Version == 0 || a.From.Tag == 0 || a.To.Tag == 0 || a.To.Version <= a.From.Version):
		return nil, fmt.Errorf("%w: revoked list changes from %v to %v", ErrInvalid, a.From, a.To)
	case !a.Full:
		kind = revokedChanges
	}
	if len(list) > MaxListed {
		return nil, fmt.Errorf("%w: %d revoked tokens, want at most %d", ErrInvalid, len(list), MaxListed)
	}
	h := sha256.New()
	var b []byte
	for _, id := range slices.Sorted(maps.Keys(list)) {
		exp := list[id]
		if !identitywire.ValidAPITokenID(id) || exp <= 0 || exp >= MaxRevokedExpiry {
			return nil, fmt.Errorf("%w: revoked token %q expiring %d", ErrInvalid, id, exp)
		}
		b = append(b[:0], byte(len(id)))
		b = append(b, id...)
		b = binary.BigEndian.AppendUint64(b, uint64(exp))
		h.Write(b)
	}
	p := make([]byte, 0, revokedPayloadLen)
	p = append(p, revokedFormat, kind)
	for _, m := range []RevokedMark{a.From, a.To} {
		p = binary.BigEndian.AppendUint64(p, m.Version)
		p = binary.BigEndian.AppendUint64(p, m.Tag)
	}
	return h.Sum(p), nil
}

// addRevoked is s with add in its revoked list as one change tagged tag,
// each token listed with the latest of its expiries: the one listed, the
// one asked, and for a made token the one made (it leaves the made list).
// changed is false when add names nothing new, so a revoke sent twice
// writes nothing. The log keeps its bounds by dropping its oldest
// changes; a change too large for them is kept alone, as the log's first.
func (s State) addRevoked(add map[string]int64, tag uint64) (next State, changed bool, err error) {
	if tag == 0 {
		return s, false, fmt.Errorf("%w: a revoked list change with tag 0", ErrInvalid)
	}
	var ids []string
	listed := map[string]int64{}
	for id, exp := range add {
		if !identitywire.ValidAPITokenID(id) || exp <= 0 || exp >= MaxRevokedExpiry {
			return s, false, fmt.Errorf("%w: revoked token %q expiring at %d", ErrInvalid, id, exp)
		}
		// The made expiry is the token's own; one asked for earlier would
		// let the token leave the list while it still works.
		exp = max(exp, s.Made[id])
		if s.Revoked[id] < exp {
			ids = append(ids, id)
			listed[id] = exp
		}
	}
	if len(ids) == 0 {
		return s, false, nil
	}
	slices.Sort(ids)
	next = s.clone()
	if next.Revoked == nil {
		next.Revoked = map[string]int64{}
	}
	for _, id := range ids {
		next.Revoked[id] = listed[id]
		delete(next.Made, id)
	}
	if n := len(next.Revoked) + len(next.Made); n > MaxListed {
		return s, false, fmt.Errorf("%w: %d revoked and made tokens, want at most %d", ErrListFull, n, MaxListed)
	}
	head := s.RevokedHead()
	log := append(next.RevokedLog, RevokedChange{RevokedMark: RevokedMark{Version: head.Version + 1, Tag: tag}, IDs: ids})
	for len(log) > MaxRevokedLog || loggedIDs(log[1:]) > MaxRevokedLogIDs {
		log = log[1:]
	}
	log[0] = RevokedChange{RevokedMark: log[0].RevokedMark}
	next.RevokedLog = slices.Clone(log)
	return next, true, nil
}

// keepRevoked is a rolled-back Secret's revoked list (#2033, #2425): st,
// with the tokens of verified it lacks added as one change of the list,
// under a tag from tag. verified is what the gateway verified in lists a
// pinned root signed (Published.Revoked), so its tokens were revoked on
// this cell; the backup's list lacks those revoked after it. A token that
// has expired, or that no state could hold, is left out. putBack counts
// the tokens added.
// st's tokens that expired PruneGrace ago leave first, as at any write.
//
// The list is bounded (MaxListed). A token already in st's made list
// moves to the revoked list and takes no room. When the others do not all
// fit, the ones that expire last go in, since they would work longest;
// lost counts the rest. Running nodes still refuse those: each keeps the
// union of the lists it read.
//
// Only a rolled-back reset calls it, and then each pass while that reset
// is pending (Signer.pendingRevokedLocked): no approval-key rotation has
// run since the restore then. At any other write the union may hold more
// than the Secret for a good reason: an approval-key rotation drops the
// old key's tokens from the list (droppedRetired), and the union keeps
// them. A reset, or a pass while it is pending, puts back the ones a
// rotation from before the backup dropped. That is needed when the backup
// is older than the rotation, since it brings the old key back; else
// their records fail anyway, and they only hold room until they expire.
func keepRevoked(st State, verified map[string]int64, now time.Time, tag func() (uint64, error)) (next State, putBack, lost int, err error) {
	st = st.pruned(now)
	add := map[string]int64{}
	var room []string // tokens that need a place of their own in the list
	for id, exp := range verified {
		exp = max(exp, st.Made[id])
		if exp <= now.Unix() || exp >= MaxRevokedExpiry || !identitywire.ValidAPITokenID(id) || st.Revoked[id] >= exp {
			continue
		}
		add[id] = exp
		if _, listed := st.Revoked[id]; !listed {
			if _, made := st.Made[id]; !made {
				room = append(room, id)
			}
		}
	}
	if free := max(MaxListed-len(st.Revoked)-len(st.Made), 0); len(room) > free {
		// Latest expiry first; the id breaks a tie, so map order never
		// picks.
		slices.SortFunc(room, func(a, b string) int {
			return cmp.Or(cmp.Compare(add[b], add[a]), strings.Compare(a, b))
		})
		for _, id := range room[free:] {
			delete(add, id)
		}
		lost = len(room) - free
	}
	if len(add) == 0 {
		return st, 0, lost, nil
	}
	t, err := tag()
	if err != nil {
		return st, 0, 0, err
	}
	next, _, err = st.addRevoked(add, t)
	if err != nil {
		return st, 0, 0, err
	}
	return next, len(add), lost, nil
}

// PruneGrace is how long after its expiry a token stays in the revoked
// and made lists. A data node drops a revoked token at its expiry by its
// own clock, so a node whose clock is behind the gateway's still refuses
// the token until it has expired there too. Ten minutes is far more skew
// than a node keeps; an entry costs about 30 bytes for that time.
const PruneGrace = 10 * time.Minute

// pruned is s without the revoked and made tokens that expired PruneGrace
// or more before now. It moves no version and logs nothing: every reader
// drops those tokens by its own clock. A list is shared, not copied, when
// none of its tokens expired.
func (s State) pruned(now time.Time) State {
	cut := now.Add(-PruneGrace).Unix()
	s.Revoked = withoutExpired(s.Revoked, cut)
	s.Made = withoutExpired(s.Made, cut)
	return s
}

// withoutExpired is m without the tokens that expired at cut or before:
// m itself when there are none, else a copy.
func withoutExpired(m map[string]int64, cut int64) map[string]int64 {
	for _, exp := range m {
		if exp <= cut {
			out := maps.Clone(m)
			maps.DeleteFunc(out, func(_ string, exp int64) bool { return exp <= cut })
			return out
		}
	}
	return m
}

// loggedIDs is the ids the changes name.
func loggedIDs(log []RevokedChange) int {
	n := 0
	for _, c := range log {
		n += len(c.IDs)
	}
	return n
}

// revokedSince is the answer to a reader that holds after (nil: none).
// send is false when it holds the head. Changes name only tokens still
// listed: one pruned at its expiry is out of every reader's union too.
func (s State) revokedSince(after *RevokedMark) (a RevokedAnswer, list map[string]int64, send bool) {
	head := s.RevokedHead()
	if after != nil {
		if *after == head {
			return RevokedAnswer{}, nil, false
		}
		for i, c := range s.RevokedLog {
			if c.RevokedMark != *after {
				continue
			}
			list = map[string]int64{}
			for _, later := range s.RevokedLog[i+1:] {
				for _, id := range later.IDs {
					if exp, ok := s.Revoked[id]; ok {
						list[id] = exp
					}
				}
			}
			return RevokedAnswer{From: *after, To: head}, list, true
		}
	}
	return RevokedAnswer{Full: true, To: head}, maps.Clone(s.Revoked), true
}

// RevokedSince is this gateway's answer to a reader that holds the mark
// after (nil: none), from the state it last read, signed by the state's
// root. Signatures are kept per generation, so
// the readers that ask after one revoke cost one signature. Unlike
// signing it outlives FreshFor: a list read before an outage still names
// tokens the customer revoked. ErrNotSigning while the gateway holds no
// state.
func (g *Signer) RevokedSince(after *RevokedMark) (RevokedList, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.revokedSinceLocked(after)
}

func (g *Signer) revokedSinceLocked(after *RevokedMark) (RevokedList, error) {
	if !g.have {
		return RevokedList{}, ErrNotSigning
	}
	st := g.loaded.State
	a, list, send := st.revokedSince(after)
	// A gateway that cannot read the Secret (no good read within
	// FreshFor) sends nothing to a reader whose version is above its own
	// head. That reader got it from a gateway that reads the Secret, and
	// gets the rest there. The full list instead (up to 600 KB) would go
	// to each reader that alternates between this gateway and a fresh one,
	// at every read, while the outage lasts. A fresh gateway a pass behind
	// still sends the full list: a higher version can be from a line a
	// restore has replaced.
	if !send || !g.signingLocked() && after != nil && after.Version > a.To.Version {
		return RevokedList{}, nil
	}
	if err := g.ringRevoked(); err != nil {
		return RevokedList{}, err
	}
	// The root is the state's, so one generation has one root.
	c := &g.revoked
	if c.signed == nil || c.gen != st.Generation {
		*c = revokedCache{gen: st.Generation, signed: map[RevokedAnswer][]byte{}}
	}
	signed, ok := c.signed[a]
	if !ok {
		if st.Root == nil {
			return RevokedList{}, ErrNoRoot
		}
		var err error
		if signed, err = SignRevoked(st.Root.signer(), a, list); err != nil {
			return RevokedList{}, err
		}
		if len(c.signed) >= maxRevokedSignatures {
			clear(c.signed)
		}
		c.signed[a] = signed
	}
	return RevokedList{RevokedAnswer: a, Revoked: list, Signed: bytes.Clone(signed)}, nil
}

// Revoke adds the API tokens in add (token id to the token's expiry, Unix
// seconds) to the Secret's revoked list as one change at the list's next
// version, takes them off the made list, and signs with the state it
// wrote. The Secret comes first: a token is never deleted before every
// node can learn it was revoked. Tokens already listed with the same or a
// later expiry write nothing (changed false), so a revoke sent twice is
// one write. Like every list write (change), it first drops the tokens
// PruneGrace past their expiry, so the list never fills with dead entries
// and a revoke of a live token fits. A Secret the next pass must change
// first is refused with ErrNotSigning (changeLocked).
func (g *Signer) Revoke(ctx context.Context, add map[string]int64) (changed bool, err error) {
	return g.change(ctx, func(st State, _ time.Time) (State, bool, error) {
		tag, err := g.revokedTag()
		if err != nil {
			return st, false, err
		}
		return st.addRevoked(add, tag)
	})
}

// revokedTag is a new revoked list version's tag. It tells this version
// from the same number on another line (a Secret restored from a backup).
// 63 random bits are plenty for that; the low bit keeps it from 0, which
// marks no version.
func (g *Signer) revokedTag() (uint64, error) {
	var b [8]byte
	if _, err := io.ReadFull(g.random(), b[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(b[:]) | 1, nil
}

// revokedCache is the RevokedSince signatures of one generation.
type revokedCache struct {
	gen    uint64
	signed map[RevokedAnswer][]byte
}
