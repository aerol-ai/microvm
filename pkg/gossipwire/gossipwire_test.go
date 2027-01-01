package gossipwire

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// full has every field set, so each cut-down copy is smaller than the one
// before it and Fit can be made to land on each in turn.
var full = NodeMeta{
	NodeID: "w1", NodeName: "w1-display", APIURL: "http://w1.w.ns.svc:21212", DataPlaneHost: "w1.w.ns.svc",
	RaftAddr: "w1.w.ns.svc:7000", InternalURL: "https://10.244.3.4:7002", Role: "worker",
	PublicHost: "sandboxes.example.com", FSMOpsVersion: 23, PATScope: "host", BuildVersion: "v0.7.8",
	Arch: "amd64", Restarting: true, CellLinked: true, LinkServer: true, CAKeyHeld: new(bool),
}

// TestFitCutsInOrder pins the order fields go in, which peers depend on:
// the CA key flag first, display fields next, internal_url next, Raft
// identity last.
func TestFitCutsInOrder(t *testing.T) {
	whole := Encode(full)
	cases := []struct {
		name    string
		limit   int
		dropped []string
	}{
		{name: "fits whole", limit: len(whole)},
		{name: "CA key flag", limit: len(whole) - 1, dropped: []string{"ck"}},
		{name: "display fields", limit: len(Encode(cutDowns(full)[0])) - 1, dropped: []string{"node_name", "public_host", "ck"}},
		{name: "internal URL", limit: len(Encode(cutDowns(full)[1])) - 1, dropped: []string{"node_name", "internal_url", "public_host", "ck"}},
		{name: "data plane and extras", limit: len(Encode(cutDowns(full)[2])) - 1,
			dropped: []string{"node_name", "data_plane_host", "internal_url", "public_host", "ps", "bv", "ar", "rs", "cl", "lk", "ck"}},
		{name: "API URL", limit: len(Encode(cutDowns(full)[3])) - 1,
			dropped: []string{"node_name", "api_url", "data_plane_host", "internal_url", "public_host", "ps", "bv", "ar", "rs", "cl", "lk", "ck"}},
		{name: "role", limit: len(Encode(cutDowns(full)[4])) - 1,
			dropped: []string{"node_name", "api_url", "data_plane_host", "internal_url", "role", "public_host", "ps", "bv", "ar", "rs", "cl", "lk", "ck"}},
		{name: "Raft identity", limit: len(Encode(cutDowns(full)[5])) - 1,
			dropped: []string{"node_name", "api_url", "data_plane_host", "raft_addr", "internal_url", "role", "public_host", "fv", "ps", "bv", "ar", "rs", "cl", "lk", "ck"}},
		{name: "nothing fits", limit: len(Encode(cutDowns(full)[6])) - 1,
			dropped: []string{"node_id", "node_name", "api_url", "data_plane_host", "raft_addr", "internal_url", "role", "public_host", "fv", "ps", "bv", "ar", "rs", "cl", "lk", "ck"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			enc, dropped := Fit(full, tc.limit)
			if len(enc) > tc.limit && string(enc) != "{}" {
				t.Fatalf("Fit gave %d bytes under a %d-byte limit", len(enc), tc.limit)
			}
			if !slices.Equal(dropped, tc.dropped) {
				t.Fatalf("dropped = %v, want %v", dropped, tc.dropped)
			}
			// Whatever is left decodes, and keeps every field not dropped.
			var got NodeMeta
			if err := json.Unmarshal(enc, &got); err != nil {
				t.Fatal(err)
			}
			if again := Dropped(full, got); !slices.Equal(again, tc.dropped) {
				t.Fatalf("decoded copy lacks %v, Fit said %v", again, tc.dropped)
			}
		})
	}
}

// TestCAKeyFlagNeverCostsAField: "ck" (#2473) is new on every server, so
// a record that fit whole before it must still go out whole, at worst
// without the flag. Under any limit between the record without it and the
// record with it, Fit sends exactly the record without it. An unset flag
// is not on the wire at all, so a gateway's or worker's record is byte for
// byte what it was.
func TestCAKeyFlagNeverCostsAField(t *testing.T) {
	without := full
	without.CAKeyHeld = nil
	for _, tc := range []struct {
		name string
		held *bool
		key  string
	}{
		{name: "held", held: func() *bool { v := true; return &v }(), key: `"ck":true`},
		{name: "missing", held: new(bool), key: `"ck":false`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := full
			m.CAKeyHeld = tc.held
			whole, base := Encode(m), Encode(without)
			if !strings.Contains(string(whole), tc.key) || len(whole) <= len(base) {
				t.Fatalf("whole record %s lacks %s", whole, tc.key)
			}
			for limit := len(base); limit < len(whole); limit++ {
				enc, dropped := Fit(m, limit)
				if string(enc) != string(base) || !slices.Equal(dropped, []string{"ck"}) {
					t.Fatalf("limit %d: sent %s, dropped %v; want the record without ck", limit, enc, dropped)
				}
			}
			if enc, dropped := Fit(m, len(whole)); string(enc) != string(whole) || dropped != nil {
				t.Fatalf("at its own size the record is cut: %s, %v", enc, dropped)
			}
		})
	}
	if strings.Contains(string(Encode(without)), `"ck"`) {
		t.Fatalf("an unset flag is on the wire: %s", Encode(without))
	}
}

// TestJoinProxyNeverCostsAField: "jp" (#2785) is new on a server behind
// trusted proxies. Under every limit, the record with it loses no field
// the record without it keeps, but the display-only ones (node_name, ck),
// which it is traded for: never public_host, which peers read (a mixed
// node serves ingress and may run the join listener), the internal URL or
// the Raft identity. And it is kept whenever the copy that trades
// node_name for it fits, so a server near the limit still says which
// listener it runs. An empty token is not on the wire, so every other
// record is byte for byte what it was.
func TestJoinProxyNeverCostsAField(t *testing.T) {
	// "ck" is display only too (`aerolvm describe node`; nothing gates on it).
	display := []string{"node_name", "ck", "jp"}
	for _, tc := range []struct {
		name string
		ck   *bool
	}{
		{name: "with ck", ck: new(bool)},
		{name: "alone"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			with, without := full, full
			with.CAKeyHeld, without.CAKeyHeld = tc.ck, tc.ck
			with.JoinProxy = "r:ef0c6a94f7e3c89b"
			keep := with
			keep.CAKeyHeld, keep.NodeName = nil, ""
			named := with
			named.CAKeyHeld, named.JoinProxy = nil, ""
			if len(Encode(named)) >= len(Encode(keep)) {
				t.Fatalf("the test record's node_name is no shorter than jp: the copy that keeps it is never tried alone")
			}
			if !strings.Contains(string(Encode(with)), `"jp":"r:ef0c6a94f7e3c89b"`) {
				t.Fatalf("whole record %s lacks jp", Encode(with))
			}
			for limit := 2; limit <= len(Encode(with)); limit++ {
				_, a := Fit(with, limit)
				_, b := Fit(without, limit)
				for _, k := range a {
					if !slices.Contains(display, k) && !slices.Contains(b, k) {
						t.Fatalf("limit %d: jp cost %q (dropped %v, without jp %v)", limit, k, a, b)
					}
				}
				if limit >= len(Encode(keep)) && slices.Contains(a, "jp") {
					t.Fatalf("limit %d: jp dropped though the copy that keeps it fits (%d bytes)", limit, len(Encode(keep)))
				}
				// Where jp cannot stay, node_name does if it fits.
				if limit < len(Encode(keep)) && limit >= len(Encode(named)) && slices.Contains(a, "node_name") {
					t.Fatalf("limit %d: node_name dropped though the copy that keeps it without jp fits (%d bytes)", limit, len(Encode(named)))
				}
			}
			var back NodeMeta
			if err := json.Unmarshal(Encode(with), &back); err != nil || back.JoinProxy != with.JoinProxy {
				t.Fatalf("decoded %+v, %v", back, err)
			}
		})
	}
	if strings.Contains(string(Encode(full)), `"jp"`) {
		t.Fatalf("an empty token is on the wire: %s", Encode(full))
	}
}

func TestEncodeAndDroppedEdges(t *testing.T) {
	if got := string(Encode(NodeMeta{NodeID: "a"})); got != `{"node_id":"a","api_url":""}` {
		t.Fatalf("Encode = %s", got)
	}
	if d := Dropped(full, full); d != nil {
		t.Fatalf("nothing dropped: %v", d)
	}
	// An empty api_url is not reported as dropped: there was nothing.
	huge := NodeMeta{NodeID: strings.Repeat("n", MaxSize)}
	if enc, d := Fit(huge, MaxSize); string(enc) != "{}" || !slices.Equal(d, []string{"node_id"}) {
		t.Fatalf("Fit(huge) = %s, dropped %v", enc, d)
	}
}
