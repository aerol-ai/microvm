package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
)

// gatewayKeysServer answers the gateway-keys route as a server would: the
// feed with rec, and a write with status (200 echoes the write).
func gatewayKeysServer(t *testing.T, ca *ClusterCA, nodeID, role string, rec GatewayKeys, status int, writes *atomic.Int32) string {
	t.Helper()
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != PublicInternalGatewayKeysPath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(rec)
			return
		}
		writes.Add(1)
		var in GatewayKeys
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if status != http.StatusOK {
			http.Error(w, "refused", status)
			return
		}
		_ = json.NewEncoder(w).Encode(in)
	})
	return tokenForwardServer(t, ca, nodeID, role, h).URL
}

// A gateway publishes to, and a node reads from, only servers that prove
// their role. A refusal keeps its meaning across the hop, so the gateway
// can tell "read your Secret again" (409) from "this cell takes none"
// (404) and "malformed" (400); a follower's 503 moves on to the next.
func TestGatewayKeysAgentCalls(t *testing.T) {
	ca, base := tokenForwardCA(t)
	ctx := context.Background()
	want := GatewayKeys{Generation: 4, Entries: [][]byte{[]byte("a"), []byte("b")}}

	var workerWrites, leaderWrites atomic.Int32
	worker := gatewayKeysServer(t, ca, "wkr-other", JoinRoleWorker, GatewayKeys{Generation: 99, Entries: [][]byte{[]byte("evil")}}, http.StatusOK, &workerWrites)
	follower := gatewayKeysServer(t, ca, "srv-2", JoinRoleServer, want, http.StatusServiceUnavailable, new(atomic.Int32))
	leader := gatewayKeysServer(t, ca, "srv-1", JoinRoleServer, want, http.StatusOK, &leaderWrites)
	a := signingAgent(base,
		Member{NodeID: "wkr-other", InternalURL: worker, Alive: true, Role: "server"},
		Member{NodeID: "srv-2", InternalURL: follower, Alive: true, Role: "server"},
		Member{NodeID: "srv-1", InternalURL: leader, Alive: true, Role: "server"},
	)
	got, err := a.PublishGatewayKeys(ctx, want)
	if err != nil || !reflect.DeepEqual(got, want) || leaderWrites.Load() != 1 {
		t.Fatalf("publish = %+v %v (leader took %d)", got, err, leaderWrites.Load())
	}
	if workerWrites.Load() != 0 {
		t.Fatal("a worker's certificate took a write")
	}
	feed, err := a.FetchGatewayKeys(ctx)
	if err != nil || feed.Generation != 4 {
		t.Fatalf("feed = %+v %v, want a server's", feed, err)
	}

	for _, tc := range []struct {
		status int
		want   error
	}{
		{http.StatusConflict, ErrGatewayKeysStale},
		{http.StatusNotFound, ErrGatewayKeysOff},
		{http.StatusBadRequest, ErrGatewayKeysInvalid},
	} {
		srv := gatewayKeysServer(t, ca, "srv-9", JoinRoleServer, want, tc.status, new(atomic.Int32))
		one := signingAgent(base, Member{NodeID: "srv-9", InternalURL: srv, Alive: true, Role: "server"})
		if _, err := one.PublishGatewayKeys(ctx, want); !errors.Is(err, tc.want) {
			t.Errorf("%d = %v, want %v", tc.status, err, tc.want)
		}
	}
	unavailable := gatewayKeysServer(t, ca, "srv-8", JoinRoleServer, want, http.StatusServiceUnavailable, new(atomic.Int32))
	one := signingAgent(base, Member{NodeID: "srv-8", InternalURL: unavailable, Alive: true, Role: "server"})
	if _, err := one.PublishGatewayKeys(ctx, want); err == nil || errors.Is(err, ErrGatewayKeysStale) || errors.Is(err, ErrGatewayKeysOff) {
		t.Fatalf("every server 503 = %v, want a plain error", err)
	}
	onlyWorker := signingAgent(base, Member{NodeID: "wkr-other", InternalURL: worker, Alive: true, Role: "server"})
	if feed, err := onlyWorker.FetchGatewayKeys(ctx); err == nil {
		t.Fatalf("a worker's certificate served the feed: %+v", feed)
	}
}

// feedSource answers the gateway-key feed with rec: as a server (a 304 for
// a read whose tag matches) or as a signer gateway (no entries and
// EntriesUnchanged, its revoked list as always), or as a build before
// #2104 (old), which ignores the tag. It keeps the tag each read sent and
// the body bytes it wrote.
type feedSource struct {
	mu        sync.Mutex
	rec       GatewayKeys
	gateway   bool
	old       bool
	tags      []string
	full      int
	unchanged int
	bytes     int
}

var feedRevoked = map[string]int64{"tok_0123456789ab": 2_000_000_000}

func (f *feedSource) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	tag := r.URL.Query().Get(GatewayKeysTagParam)
	f.tags = append(f.tags, tag)
	match := !f.old && tag != "" && tag == GatewayKeysTag(f.rec)
	var out any = f.rec
	switch {
	case match && !f.gateway:
		f.unchanged++
		w.WriteHeader(http.StatusNotModified)
		return
	case match:
		f.unchanged++
		out = GatewayKeysAnswer{GatewayKeys: GatewayKeys{Generation: f.rec.Generation}, Revoked: feedRevoked, EntriesUnchanged: true}
	case f.gateway:
		f.full++
		out = GatewayKeysAnswer{GatewayKeys: f.rec, Revoked: feedRevoked}
	default:
		f.full++
	}
	body, _ := json.Marshal(out)
	f.bytes += len(body)
	_, _ = w.Write(body)
}

func (f *feedSource) set(rec GatewayKeys) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec = rec
}

func (f *feedSource) last() (tag string, full, unchanged int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tags[len(f.tags)-1], f.full, f.unchanged
}

// TestGatewayKeysConditionalRead (#2104): a node sends the tag of the
// entries it last read in full from each kind of source. A source that
// still holds them answers "not modified" (a server's 304, a gateway's
// EntriesUnchanged), and the read returns the entries it holds, as a full
// answer would have. A changed record comes in full. A source on the build
// before ignores the tag and answers in full every time, which the node
// takes as before.
func TestGatewayKeysConditionalRead(t *testing.T) {
	ca, base := tokenForwardCA(t)
	ctx := context.Background()
	first := GatewayKeys{Generation: 4, Entries: [][]byte{[]byte("a"), []byte("b")}}
	next := GatewayKeys{Generation: 5, Entries: [][]byte{[]byte("b"), []byte("c")}}
	for _, tc := range []struct {
		name         string
		gateway, old bool
	}{
		{"server", false, false},
		{"server on the build before", false, true},
		{"gateway", true, false},
		{"gateway on the build before", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &feedSource{rec: first, gateway: tc.gateway, old: tc.old}
			var a *Agent
			read := func() GatewayKeys {
				t.Helper()
				if !tc.gateway {
					got, err := a.FetchGatewayKeys(ctx)
					if err != nil {
						t.Fatalf("read: %v", err)
					}
					return got
				}
				got, err := a.FetchGatewayKeysFromGateways(ctx, GatewayKeysAsk{})
				if err != nil {
					t.Fatalf("read: %v", err)
				}
				if !reflect.DeepEqual(got.Revoked, feedRevoked) || got.EntriesUnchanged {
					t.Fatalf("the gateway's answer lost its other parts: %+v", got)
				}
				return got.GatewayKeys
			}
			if tc.gateway {
				a = signingAgent(base, gw("gw-1", tokenForwardServer(t, ca, "gw-1", JoinRoleIngress, src).URL))
			} else {
				a = signingAgent(base, Member{NodeID: "srv-1", InternalURL: tokenForwardServer(t, ca, "srv-1", JoinRoleServer, src).URL, Alive: true, Role: "server"})
			}
			wantUnchanged := func(n int) int {
				if tc.old {
					return 0
				}
				return n
			}

			// The first read holds nothing, so it sends no tag.
			if got := read(); !reflect.DeepEqual(got, first) {
				t.Fatalf("first read = %+v, want %+v", got, first)
			}
			if tag, _, _ := src.last(); tag != "" {
				t.Fatalf("the first read sent tag %q", tag)
			}
			// The same record: the source sends no entries, and the read
			// returns the ones held. A caller that changes what it got
			// does not change what the next read returns.
			got := read()
			if !reflect.DeepEqual(got, first) {
				t.Fatalf("unchanged read = %+v, want %+v", got, first)
			}
			got.Entries[0][0] = 'x'
			if got := read(); !reflect.DeepEqual(got, first) {
				t.Fatalf("a read after the caller changed its copy = %+v, want %+v", got, first)
			}
			if tag, full, unchanged := src.last(); tag != GatewayKeysTag(first) || unchanged != wantUnchanged(2) || full != 3-wantUnchanged(2) {
				t.Fatalf("tag %q, %d full, %d unchanged; want the record's tag, %d unchanged", tag, full, unchanged, wantUnchanged(2))
			}
			// A new record comes in full, and is the one held next.
			src.set(next)
			if got := read(); !reflect.DeepEqual(got, next) {
				t.Fatalf("read after a rotation = %+v, want %+v", got, next)
			}
			if got := read(); !reflect.DeepEqual(got, next) {
				t.Fatalf("unchanged read after a rotation = %+v, want %+v", got, next)
			}
			if tag, full, unchanged := src.last(); tag != GatewayKeysTag(next) || unchanged != wantUnchanged(3) || full != 5-wantUnchanged(3) {
				t.Fatalf("tag %q, %d full, %d unchanged; want the new record's tag, %d unchanged", tag, full, unchanged, wantUnchanged(3))
			}
		})
	}
}

// A gateway that answers "unchanged" to a read that sent no tag names no
// entries the node holds: the read fails, and takes no empty generation.
func TestGatewayKeysUnchangedWithNoTag(t *testing.T) {
	ca, base := tokenForwardCA(t)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(GatewayKeysAnswer{GatewayKeys: GatewayKeys{Generation: 9}, EntriesUnchanged: true})
	})
	a := signingAgent(base, gw("gw-1", tokenForwardServer(t, ca, "gw-1", JoinRoleIngress, h).URL))
	if got, err := a.FetchGatewayKeysFromGateways(context.Background(), GatewayKeysAsk{}); !errors.Is(err, errGatewayKeysUnasked) {
		t.Fatalf("read = %+v %v, want errGatewayKeysUnasked", got, err)
	}
}

// The tag names the generation and the entries as a set: the order does
// not count, and neither entries split another way nor another
// generation share it.
func TestGatewayKeysTag(t *testing.T) {
	k := func(gen uint64, entries ...string) GatewayKeys {
		out := GatewayKeys{Generation: gen}
		for _, e := range entries {
			out.Entries = append(out.Entries, []byte(e))
		}
		return out
	}
	base := GatewayKeysTag(k(3, "ab", "c"))
	for _, tc := range []struct {
		name string
		k    GatewayKeys
		same bool
	}{
		{"same entries", k(3, "ab", "c"), true},
		{"another order", k(3, "c", "ab"), true},
		{"another generation", k(4, "ab", "c"), false},
		{"entries split another way", k(3, "a", "bc"), false},
		{"one entry fewer", k(3, "ab"), false},
		{"none", k(3), false},
	} {
		if got := GatewayKeysTag(tc.k) == base; got != tc.same {
			t.Errorf("%s: same tag %v, want %v", tc.name, got, tc.same)
		}
	}
	if GatewayKeysTag(GatewayKeys{}) == "" {
		t.Fatal("no record has an empty tag: an empty tag is no tag")
	}
}
