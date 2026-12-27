package edgedns

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// How the report reaches the cell (#2268). Only the data plane a control
// cell serves may set the cell's report, so the cell takes it only from
// one of that data plane's gateways, as itself, over its own link session.
// The gateway's certificate is signed by the customer's data-plane CA, and
// the cell's role pins take only that CA for a gateway, so no other
// customer can make one. The enrollment credential cannot either, and the
// cell no longer takes a report under it.
//
//	the operator ─► ConfigMap <cluster>-edge-report (report.json)
//	  ─► every gateway, a directory mount ─► SB_CLUSTER_EDGE_REPORT_FILE
//	  ─► POST InternalEdgeStatePath to the cell's leader, over the link
//	  ─► the gateway's /health says what the cell made of it
//	     (edge_report, models.EdgeReportStatus)
//	  ─► the operator reads that and records EdgeStateRefused
//
// Kubernetes RBAC on that one ConfigMap is what guards the hand-off: the
// people who can write it can already change the gateways.

// The refusals the report's routes add (ErrorBody.Error).
const (
	// ErrCodeNotGateway (403): the cell takes a report only from a
	// gateway of its data plane, over the link, as itself.
	ErrCodeNotGateway = "not_gateway"
	// ErrCodeNoRolePins (403): the cell has no role pins, so a gateway's
	// certificate does not prove it is the data plane's.
	ErrCodeNoRolePins = "no_role_pins"
	// ErrCodeStaleReport (409): the report's Generation is older than the
	// one the leader holds, which it took less than a few minutes ago. The
	// kubelet swaps a changed ConfigMap into each gateway at its own time,
	// so a gateway can still have the report before the last. The gateway
	// shows it as failed and tries again in 30 seconds; by then the
	// kubelet has most likely swapped the new file in.
	ErrCodeStaleReport = "stale_report"
)

// MaxReportFileBytes caps the report file a gateway reads, and the body
// the cell takes: a report at its caps is under 3 KiB.
const MaxReportFileBytes = 16 << 10

// What a gateway's /health says of the last report it sent (edge_report's
// state, models.EdgeReportStatus).
const (
	// GatewayReportWaiting: no report to send yet. The file is not there
	// or is empty: the operator has not written one.
	GatewayReportWaiting = "waiting"
	// GatewayReportTaken: the cell's leader took it.
	GatewayReportTaken = "taken"
	// GatewayReportRefused: the cell refused it; Code says why. The
	// gateway sends it again when it changes, and every 5 minutes (every
	// hour for ErrCodeNoRecordedDomain).
	GatewayReportRefused = "refused"
	// GatewayReportFailed: it did not reach the leader, or the leader
	// could not take it now (Code). The gateway tries again in 30 seconds;
	// in 1 hour for GatewayCodeNoRoute, and at its next read of the file
	// for GatewayCodeNoLeader.
	GatewayReportFailed = "failed"
	// GatewayReportBadFile: the file is not a report (Code says how); the
	// gateway sends nothing until it is.
	GatewayReportBadFile = "bad_file"
)

// The codes a gateway sets itself, apart from the cell's.
const (
	// GatewayCodeTooLarge: the file is over MaxReportFileBytes.
	GatewayCodeTooLarge = "too_large"
	// GatewayCodeNotAReport: the file does not read as a report.
	GatewayCodeNotAReport = "not_a_report"
	// GatewayCodeNoLeader: the link names no leader of the cell yet.
	GatewayCodeNoLeader = "no_leader"
	// GatewayCodeUnreachable: the call did not get an answer.
	GatewayCodeUnreachable = "unreachable"
	// GatewayCodeNoRoute: the cell has no route for it (a build from
	// before #2268).
	GatewayCodeNoRoute = "no_route"
)

// ReportDigest names a report file's bytes: the operator compares it with
// what it wrote, so it reads a gateway's outcome only for the report it
// has now. 16 hex digits of SHA-256.
func ReportDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

// ErrReportFile wraps every reason ReadReportFile refuses a file.
var ErrReportFile = errors.New("edge report file")

// ReadReportFile reads a report file, as a gateway does before it sends
// it. A missing or empty file is no report (ok false, no error): the
// operator has not written one yet. A file over MaxReportFileBytes, or one
// that is not one JSON report with a domain, is refused with the
// gateway's code. raw is what was read, for ReportDigest, on a refusal
// too: the operator can then tell which file a gateway refused. The shape
// is all this checks: the cell checks what the report says (Check).
func ReadReportFile(path string) (rep Report, raw []byte, ok bool, code string, err error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return Report{}, nil, false, "", nil
	}
	if err != nil {
		return Report{}, nil, false, GatewayCodeNotAReport, fmt.Errorf("%w: %w", ErrReportFile, err)
	}
	defer f.Close()
	raw, err = io.ReadAll(io.LimitReader(f, MaxReportFileBytes+1))
	switch {
	case err != nil:
		return Report{}, nil, false, GatewayCodeNotAReport, fmt.Errorf("%w: %w", ErrReportFile, err)
	case len(raw) > MaxReportFileBytes:
		return Report{}, raw, false, GatewayCodeTooLarge, fmt.Errorf("%w: over %d bytes", ErrReportFile, MaxReportFileBytes)
	case len(bytes.TrimSpace(raw)) == 0:
		return Report{}, nil, false, "", nil
	}
	rep, err = DecodeReport(raw)
	if err != nil {
		return Report{}, raw, false, GatewayCodeNotAReport, err
	}
	return rep, raw, true, "", nil
}

// DecodeReport reads one JSON report with a domain: the shape a gateway
// checks in its file, and the cell in a body.
func DecodeReport(raw []byte) (Report, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var rep Report
	if err := dec.Decode(&rep); err != nil {
		return Report{}, fmt.Errorf("%w: %w", ErrReportFile, err)
	}
	if dec.More() {
		return Report{}, fmt.Errorf("%w: more than one JSON value", ErrReportFile)
	}
	if strings.TrimSpace(rep.Domain) == "" {
		return Report{}, fmt.Errorf("%w: no domain", ErrReportFile)
	}
	return rep, nil
}
