package cluster

// The cell's side of a gateway's edge state report (#2268; pkg/edgedns
// gateway_report.go has the whole path). Only the data plane this cell
// serves may set the report, so the leader takes it only when all of
// these hold:
//
//   - it came over the link (ArrivedOverLink): from the customer's
//     network, on a gateway's own session;
//   - the cell runs with role pins (SB_CLUSTER_CA_PINS_FILE), and the
//     caller's verified certificate reads as a gateway (PeerRole). The
//     pins take a gateway only from the customer's data-plane CA, so no
//     other customer can make one, and neither can the enrollment
//     credential. A worker behind the gateway also arrives over the link,
//     with its own certificate, and is refused;
//   - this server leads now: a follower answers 503 not_leader and the
//     gateway sends again to the leader its link sync names. There is no
//     forward, so nothing has to vouch for a hop;
//   - the report passes Report.Check against the cell's rules;
//   - it is not older than the report this leader took in the last few
//     minutes (edgeStaleGrace, 409 stale_report): a gateway the kubelet
//     has not given the operator's new file yet (#2311).
//
// Without the link the route is not installed and answers 404. A cell
// with the link but no SB_CLUSTER_EDGE_DOMAIN answers 409
// no_recorded_domain, as the public route did.

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"

	"github.com/aerol-ai/microvm/pkg/edgedns"
)

// InternalEdgeStatePath is where a gateway sends its edge state report to
// the cell's leader, over its link session.
const InternalEdgeStatePath = "/internal/edge-state"

// edgeReportError is a refusal of a gateway's report: the status and code
// the route answers with.
type edgeReportError struct {
	status int
	code   string
	reason string
}

func (e *edgeReportError) Error() string { return e.code + ": " + e.reason }

// edgeCodeInternal is the route's answer to a failure of its own (500).
const edgeCodeInternal = "internal"

// edgeCellCodes are every code the route answers with. A gateway shows
// these on /health (edgeReportOutcome), and a code it does not know only
// from an answer with the route's mark (edgeRefusal). An answer with any
// other "error" came from something between, whose words may be
// anything, and they stay in the gateway's log (#2311).
var edgeCellCodes = map[string]bool{
	edgedns.ErrCodeNotGateway:       true,
	edgedns.ErrCodeNoRolePins:       true,
	edgedns.ErrCodeNoRecordedDomain: true,
	edgedns.ErrCodeInvalidReport:    true,
	edgedns.ErrCodeRateLimited:      true,
	edgedns.ErrCodeNotLeader:        true,
	edgedns.ErrCodeStaleReport:      true,
	edgeCodeInternal:                true,
}

// edgeRefusal is the route's refusal on the wire: edgedns.ErrorBody and
// the route's mark. The route writes Route = InternalEdgeStatePath on
// every refusal, and no other answer has it, not even the internal
// server's peer checks. So a gateway can show a code added after it was
// built, from a newer cell, and still keep any other answer's words off
// /health (#2321). A gateway from before the mark reads the same body and
// skips the field.
type edgeRefusal struct {
	edgedns.ErrorBody
	Route string `json:"route,omitempty"`
}

// edgeCodeMax is the longest code a gateway shows from the mark alone.
const edgeCodeMax = 32

// edgeShownCode is the code /health may show for an answer: one the route
// writes today (edgeCellCodes), or, from an answer with the route's mark,
// any code of 1 to edgeCodeMax lower-case letters and "_". Anything else
// is "". /health needs no token, so the shape check stays even for a
// marked answer.
func edgeShownCode(body edgeRefusal) string {
	code := body.Error
	if edgeCellCodes[code] {
		return code
	}
	// "" passes the loop below, and is "" anyway.
	if body.Route != InternalEdgeStatePath || len(code) > edgeCodeMax {
		return ""
	}
	for i := 0; i < len(code); i++ {
		if c := code[i]; c != '_' && (c < 'a' || c > 'z') {
			return ""
		}
	}
	return code
}

// edgeReportFunc is the internal server's hook: r is the call (its
// context says whether it came over the link), leaf the sender's verified
// certificate.
type edgeReportFunc func(r *http.Request, peerID string, leaf *x509.Certificate, rep edgedns.Report) (edgedns.ReportState, error)

// takeEdgeReport is the hook on a cell with the link (New).
func (c *Cluster) takeEdgeReport(r *http.Request, peerID string, leaf *x509.Certificate, rep edgedns.Report) (edgedns.ReportState, error) {
	st, err := c.checkEdgeReport(r, peerID, leaf, rep)
	if err != nil {
		edgeReportRefused.Add(1)
		var re *edgeReportError
		// A follower's answer is the normal path after a leader change, and
		// a stale report the normal path in a ConfigMap swap.
		if !errors.As(err, &re) || (re.code != edgedns.ErrCodeNotLeader && re.code != edgedns.ErrCodeStaleReport) {
			c.edgeLog.Warn(c.logger, peerID, "cluster: refused a gateway's edge state report", "node_id", peerID, "error", err)
		}
	}
	return st, err
}

func (c *Cluster) checkEdgeReport(r *http.Request, peerID string, leaf *x509.Certificate, rep edgedns.Report) (edgedns.ReportState, error) {
	if !ArrivedOverLink(r) {
		return edgedns.ReportState{}, &edgeReportError{http.StatusForbidden, edgedns.ErrCodeNotGateway,
			"the edge state report is taken only from the data plane's gateways, over the link"}
	}
	// Checked on every report, not only at boot (config refuses a domain
	// without the pins file): without pins, a certificate that says
	// gateway proves nothing about whose gateway it is.
	if !c.rolePinned() {
		return edgedns.ReportState{}, &edgeReportError{http.StatusForbidden, edgedns.ErrCodeNoRolePins,
			"this cell has no role pins (SB_CLUSTER_CA_PINS_FILE), so it cannot tell its data plane's gateways from any other"}
	}
	if role := PeerRole(c, peerID, leaf); role != JoinRoleIngress {
		return edgedns.ReportState{}, &edgeReportError{http.StatusForbidden, edgedns.ErrCodeNotGateway,
			fmt.Sprintf("node %q (role %q) is not a gateway of this cell's data plane", peerID, role)}
	}
	if c.edgeRules.Domain == "" {
		return edgedns.ReportState{}, &edgeReportError{http.StatusConflict, edgedns.ErrCodeNoRecordedDomain,
			"this cell has no edge domain recorded (SB_CLUSTER_EDGE_DOMAIN), so it takes no edge state report"}
	}
	if leading, _ := c.leaderTerm(); !leading {
		return edgedns.ReportState{}, edgeNotLeader()
	}
	checked, err := rep.Check(c.edgeRules)
	if err != nil {
		return edgedns.ReportState{}, &edgeReportError{http.StatusBadRequest, edgedns.ErrCodeInvalidReport, err.Error()}
	}
	p, err := c.putEdgeState(checked)
	switch {
	case errors.Is(err, ErrNotLeader):
		return edgedns.ReportState{}, edgeNotLeader()
	case errors.Is(err, ErrEdgeReportStale):
		return edgedns.ReportState{}, &edgeReportError{http.StatusConflict, edgedns.ErrCodeStaleReport, err.Error()}
	case errors.Is(err, ErrEdgeStateRateLimited):
		return edgedns.ReportState{}, &edgeReportError{http.StatusTooManyRequests, edgedns.ErrCodeRateLimited, err.Error()}
	case err != nil:
		return edgedns.ReportState{}, err
	}
	if p.changed && c.logger != nil {
		c.logger.Info("cluster: a gateway reported the edge state", "node_id", peerID,
			"domain", checked.Domain, "addresses", checked.Addresses, "dns", checked.DNS.Status, "dns_reason", checked.DNS.Reason, "cert_not_after_unix", checked.CertNotAfterUnix)
	}
	if p.flip {
		c.edgeLog.Warn(c.logger, "flip", "cluster: the edge state report went back to the one before the last; two data planes under one data-plane CA may be reporting at once",
			"node_id", peerID, "domain", checked.Domain, "addresses", checked.Addresses)
	}
	return c.EdgeState()
}

// edgeNotLeader is a follower's answer. Its reason carries ErrNotLeader's
// text, which the gateway's peer client reads as ErrNotLeader.
func edgeNotLeader() *edgeReportError {
	return &edgeReportError{http.StatusServiceUnavailable, edgedns.ErrCodeNotLeader, ErrNotLeader.Error() + ": send the report to the leader the link names"}
}
