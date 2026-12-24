package api

import (
	"bytes"
	"log/slog"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// A refused ticket writes one denied record per reason, however often it
// is sent, with SB_AUDIT_API_RECORDS=off as with on; every refusal is still
// counted. Another ticket, or the same one refused for another reason,
// writes its own record (review of #1979, round 2, F2-3).
func TestFleetTicketDeniedRecordsOncePerTicket(t *testing.T) {
	key := ticketKey(1)
	for _, policy := range []string{config.AuditAPIRecordsOff, ""} {
		svc := service.New(config.Config{AuditAPIRecords: policy}, discardLogger(), storeWith(t, "ft-deny"+policy), nil, nil, nil, nil, nil, nil)
		sink := &recSink{}
		svc.UseAuditSinkForTest(sink)
		s := NewServer(discardLogger(), svc, nil, nil, remoteCellConfig(key), "pat-token", nil)
		leaderSinceLongAgo(t, s)
		h, ran := ticketProbe(s)
		const drain = "/v1/cluster/nodes/w-1/drain"
		send := func(method, target, bearer, body string) int {
			req := newTicketRequest(method, target, body)
			req.Header.Set("Authorization", "Bearer "+bearer)
			return serveReq(h, req).Code
		}
		ticket := ticketFor(t, newTicketRequest(http.MethodPost, drain, ""), "", "node.drain")
		bearer := bearerOf(t, key, ticket)
		before := authCounter(authFailures, "fleet_ticket", "wrong_body")
		for range 5 {
			if code := send(http.MethodPost, drain, bearer, `{"x":1}`); code != http.StatusForbidden {
				t.Fatalf("%q: wrong body: %d", policy, code)
			}
		}
		if got := authCounter(authFailures, "fleet_ticket", "wrong_body") - before; got != 5 {
			t.Fatalf("%q: counted %d refusals, want 5", policy, got)
		}
		// The same ticket on a route it does not name: another reason.
		if code := send(http.MethodDelete, "/v1/cluster/orphans/sb-1", bearer, ""); code != http.StatusForbidden {
			t.Fatalf("%q: wrong route: %d", policy, code)
		}
		send(http.MethodDelete, "/v1/cluster/orphans/sb-1", bearer, "")
		// Another ticket, refused the same way.
		other := ticketFor(t, newTicketRequest(http.MethodPost, drain, ""), "", "node.drain")
		send(http.MethodPost, drain, bearerOf(t, key, other), `{"x":1}`)
		// Records may land in any order: count them by ticket.
		sink.waitRecords(t, 3)
		time.Sleep(50 * time.Millisecond)
		recs := sink.records()
		got := map[string]int{}
		for i, rec := range recs {
			if rec.Result != auditlog.APIResultDenied || rec.Caller == nil {
				t.Fatalf("%q: record %d: %+v", policy, i, rec)
			}
			got[rec.Caller.ID]++
		}
		if want := map[string]int{"fleet_ticket:" + ticket.IDString(): 2, "fleet_ticket:" + other.IDString(): 1}; !maps.Equal(got, want) {
			t.Fatalf("%q: records by ticket %v, want %v", policy, got, want)
		}
		if len(ran()) != 0 {
			t.Fatalf("%q: the handler ran", policy)
		}
	}
}

// recordTicketDenial: a caller that is not a ticket, and a server with no
// tickets, are not limited; a key is held until its ticket expires (plus
// replayHold); a full table records nothing new, with a warning.
func TestRecordTicketDenial(t *testing.T) {
	var logs bytes.Buffer
	s := &Server{ticketDenials: newHeldTickets[ticketDenialKey](2), logger: slog.New(slog.NewTextHandler(&logs, nil))}
	live := func(id string) controlplane.Access {
		return controlplane.FleetTicketAccess(controlplane.FleetTicketCall{ID: id}, time.Now().Add(time.Minute))
	}
	customer := oidcAccess(controlplane.FleetTeam, controlplane.RoleAdmin)
	for i := range 3 {
		if !s.recordTicketDenial(customer, "server_node") {
			t.Fatalf("a customer's refusal %d was limited", i)
		}
	}
	if !s.recordTicketDenial(live("a"), "wrong_route") || s.recordTicketDenial(live("a"), "wrong_route") {
		t.Fatal("ticket a: want the first refusal recorded, not the second")
	}
	if !s.recordTicketDenial(live("a"), "wrong_body") {
		t.Fatal("ticket a, another reason: not recorded")
	}
	// Full: ticket b is not recorded, and a warning says so.
	if s.recordTicketDenial(live("b"), "wrong_route") || !strings.Contains(logs.String(), "not recorded") {
		t.Fatalf("a full table recorded ticket b; log %q", logs.String())
	}
	// A ticket past its expiry and hold lets go of its keys.
	gone := controlplane.FleetTicketAccess(controlplane.FleetTicketCall{ID: "c"}, time.Now().Add(-replayHold-time.Second))
	s2 := &Server{ticketDenials: newHeldTickets[ticketDenialKey](1)}
	if !s2.recordTicketDenial(gone, "wrong_route") || !s2.recordTicketDenial(gone, "wrong_route") || !s2.recordTicketDenial(live("d"), "wrong_route") {
		t.Fatal("an expired ticket's key was still held")
	}
	if !(&Server{}).recordTicketDenial(live("e"), "wrong_route") || !(&Server{}).recordTicketDenial(live("e"), "wrong_route") {
		t.Fatal("a server with no tickets limited a ticket's records")
	}
	// The full-table warning needs no logger.
	quiet := &Server{ticketDenials: newHeldTickets[ticketDenialKey](0)}
	if quiet.recordTicketDenial(live("f"), "wrong_route") {
		t.Fatal("a table of size 0 recorded")
	}
}
