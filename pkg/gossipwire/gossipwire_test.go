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
	Arch: "amd64", Restarting: true, CellLinked: true, LinkServer: true,
}

// TestFitCutsInOrder pins the order fields go in, which peers depend on:
// display fields first, internal_url next, Raft identity last.
func TestFitCutsInOrder(t *testing.T) {
	whole := Encode(full)
	cases := []struct {
		name    string
		limit   int
		dropped []string
	}{
		{name: "fits whole", limit: len(whole)},
		{name: "display fields", limit: len(whole) - 1, dropped: []string{"node_name", "public_host"}},
		{name: "internal URL", limit: len(Encode(cutDowns(full)[0])) - 1, dropped: []string{"node_name", "internal_url", "public_host"}},
		{name: "data plane and extras", limit: len(Encode(cutDowns(full)[1])) - 1,
			dropped: []string{"node_name", "data_plane_host", "internal_url", "public_host", "ps", "bv", "ar", "rs", "cl", "lk"}},
		{name: "API URL", limit: len(Encode(cutDowns(full)[2])) - 1,
			dropped: []string{"node_name", "api_url", "data_plane_host", "internal_url", "public_host", "ps", "bv", "ar", "rs", "cl", "lk"}},
		{name: "role", limit: len(Encode(cutDowns(full)[3])) - 1,
			dropped: []string{"node_name", "api_url", "data_plane_host", "internal_url", "role", "public_host", "ps", "bv", "ar", "rs", "cl", "lk"}},
		{name: "Raft identity", limit: len(Encode(cutDowns(full)[4])) - 1,
			dropped: []string{"node_name", "api_url", "data_plane_host", "raft_addr", "internal_url", "role", "public_host", "fv", "ps", "bv", "ar", "rs", "cl", "lk"}},
		{name: "nothing fits", limit: len(Encode(cutDowns(full)[5])) - 1,
			dropped: []string{"node_id", "node_name", "api_url", "data_plane_host", "raft_addr", "internal_url", "role", "public_host", "fv", "ps", "bv", "ar", "rs", "cl", "lk"}},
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
