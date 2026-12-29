package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/sdk/go/pkg/microvm"
)

// The create control's verb (internal/cluster/fsm_create_control.go, the
// routes in pkg/api/v1/cluster_create_control.go), so a runbook needs no
// raw HTTP. It shows, pauses and resumes new creates; it never sets the
// cut-off grant, which is the fleet manager's.

const createControlPath = "/v1/cluster/create-control"

// createControlStatus is the fields of GET /v1/cluster/create-control the
// CLI reads and sends back. The CLI may not import internal/cluster
// (deps_test.go); --json prints the server's whole answer. Grant is kept
// raw, so a pause or resume sends the grant back exactly as it read it.
type createControlStatus struct {
	Version     uint64          `json:"version"`
	Grant       json.RawMessage `json:"grant,omitempty"`
	Paused      bool            `json:"paused"`
	PauseReason string          `json:"pause_reason,omitempty"`
	By          string          `json:"by,omitempty"`
	At          time.Time       `json:"at"`
	Link        bool            `json:"link"`
	Leader      string          `json:"leader,omitempty"`
	Shares      []struct {
		State string `json:"state"`
	} `json:"shares,omitempty"`
	// SharesIssued and SharesUnknown count every share. A server that
	// lists only some of them (shares_truncated) sends them; an older one
	// lists every share and sends neither.
	SharesIssued  *int                      `json:"shares_issued,omitempty"`
	SharesUnknown *int                      `json:"shares_unknown,omitempty"`
	Outstanding   *createControlOutstanding `json:"outstanding,omitempty"`
	CutoffWindow  *createControlWindow      `json:"cutoff_window,omitempty"`
}

// createControlOutstanding is the part of the grant that may have been
// spent (U), and the creates reported with no final outcome yet.
type createControlOutstanding struct {
	Sandboxes        int64   `json:"sandboxes"`
	VCPU             float64 `json:"vcpu"`
	MemoryMB         int64   `json:"memory_mb"`
	UnsettledRecords int     `json:"unsettled_records"`
}

// createControlWindow is the cut-off window, while it is open.
type createControlWindow struct {
	SawCut           bool  `json:"saw_cut"`
	OpenedIndex      int64 `json:"opened_index"`
	Tombstones       int   `json:"tombstones"`
	FilterTombstones int64 `json:"filter_tombstones"`
}

// createControlGrant is the grant's fields the CLI prints.
type createControlGrant struct {
	DataPlane   string  `json:"data_plane"`
	Sandboxes   int     `json:"sandboxes"`
	VCPU        float64 `json:"vcpu"`
	MemoryMB    int     `json:"memory_mb"`
	LifeSeconds int     `json:"life_seconds"`
}

// createControlChange is the PUT body: the whole new state, and the
// version it was read at.
type createControlChange struct {
	Version     uint64          `json:"version"`
	Grant       json.RawMessage `json:"grant,omitempty"`
	Paused      bool            `json:"paused"`
	PauseReason string          `json:"pause_reason,omitempty"`
}

// createControlVersionConflict is the server's code for a PUT that read an
// older version.
const createControlVersionConflict = "create_control_version_conflict"

func runCreateControl(ctx context.Context, a *app, args []string) int {
	sub := "show"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "show":
		return runCreateControlShow(ctx, a, args)
	case "pause":
		return runCreateControlSet(ctx, a, args, true)
	case "resume":
		return runCreateControlSet(ctx, a, args, false)
	}
	return a.usageError(nil, "create-control", "unknown subcommand %q: expected show, pause or resume", sub)
}

func runCreateControlShow(ctx context.Context, a *app, args []string) int {
	fs, c := a.newFlagSet("create-control")
	pos, _, err := parseArgs(fs, args)
	if err != nil {
		return a.flagError(c, "create-control", err)
	}
	if len(pos) > 0 {
		return a.usageError(c, "create-control", "unexpected argument %q", pos[0])
	}
	var raw json.RawMessage
	if err := a.clusterCall(ctx, c, http.MethodGet, createControlPath, nil, &raw); err != nil {
		return a.fail(c, err, exitError)
	}
	return a.printCreateControl(c, raw)
}

// runCreateControlSet pauses (with a reason) or resumes new creates: it
// reads the record, then writes it back with the pause changed and the
// grant as it was, at the version it read. A change made between the two
// is refused, and the command says so rather than retry: the person
// decides again on what is there now.
func runCreateControlSet(ctx context.Context, a *app, args []string, pause bool) int {
	fs, c := a.newFlagSet("create-control")
	var reason string
	if pause {
		fs.StringVar(&reason, "reason", "", "")
	}
	pos, _, err := parseArgs(fs, args)
	if err != nil {
		return a.flagError(c, "create-control", err)
	}
	if len(pos) > 0 {
		return a.usageError(c, "create-control", "unexpected argument %q (put the reason in --reason)", pos[0])
	}
	if pause && strings.TrimSpace(reason) == "" {
		return a.usageError(c, "create-control", "--reason is required: say why new creates stop")
	}
	var cur createControlStatus
	if err := a.clusterCall(ctx, c, http.MethodGet, createControlPath, nil, &cur); err != nil {
		return a.fail(c, err, exitError)
	}
	change := createControlChange{Version: cur.Version, Grant: cur.Grant, Paused: pause, PauseReason: strings.TrimSpace(reason)}
	var raw json.RawMessage
	// Not retried (clusterCall retries only reads): a PUT that landed
	// answers a second one with a version conflict, which would hide it.
	if err := a.clusterCall(ctx, c, http.MethodPut, createControlPath, change, &raw); err != nil {
		var apiErr *microvm.APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusConflict && apiErr.Code == createControlVersionConflict {
			err = errors.New("the create control changed meanwhile; run `aerolvm create-control show`, then run this again")
		}
		return a.fail(c, err, exitError)
	}
	return a.printCreateControl(c, raw)
}

func (a *app) printCreateControl(c *commonFlags, raw json.RawMessage) int {
	if c.json {
		a.printJSON(raw)
		return exitOK
	}
	var st createControlStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return a.fail(c, fmt.Errorf("could not read the create control: %w", err), exitError)
	}
	w := a.stdout
	state := "allowed"
	if st.Paused {
		state = "paused: " + st.PauseReason
	}
	fmt.Fprintf(w, "new creates: %s\n", state)
	grant := "none"
	if len(st.Grant) > 0 && string(st.Grant) != "null" {
		var g createControlGrant
		if err := json.Unmarshal(st.Grant, &g); err != nil {
			return a.fail(c, fmt.Errorf("could not read the cut-off grant: %w", err), exitError)
		}
		grant = fmt.Sprintf("%s: %d sandboxes, %g vCPU, %d MB, each share lives %s", g.DataPlane, g.Sandboxes, g.VCPU, g.MemoryMB,
			time.Duration(g.LifeSeconds)*time.Second)
	} else if !st.Link {
		grant += " (this cell has no link)"
	}
	fmt.Fprintf(w, "cut-off grant: %s\n", grant)
	if o := st.Outstanding; o != nil {
		issued, unknown := 0, 0
		if st.SharesIssued != nil || st.SharesUnknown != nil {
			if st.SharesIssued != nil {
				issued = *st.SharesIssued
			}
			if st.SharesUnknown != nil {
				unknown = *st.SharesUnknown
			}
		} else {
			for _, s := range st.Shares {
				if s.State == "unknown" {
					unknown++
				} else {
					issued++
				}
			}
		}
		fmt.Fprintf(w, "cut-off shares: %d out, %d expired with spend unknown; counted against the grant: %d sandboxes, %g vCPU, %d MB; %d cut-off creates not yet settled\n",
			issued, unknown, o.Sandboxes, o.VCPU, o.MemoryMB, o.UnsettledRecords)
	}
	if cw := st.CutoffWindow; cw != nil {
		seen := "no cut seen yet"
		if cw.SawCut {
			seen = "a cut was seen"
		}
		fmt.Fprintf(w, "cut-off window: open since version %d, %s; %d tombstones", cw.OpenedIndex, seen, cw.Tombstones)
		if cw.FilterTombstones > 0 {
			fmt.Fprintf(w, ", %d more in the filter", cw.FilterTombstones)
		}
		fmt.Fprintln(w)
	}
	if st.Version > 0 {
		fmt.Fprintf(w, "last change: by %s at %s (version %d)\n", st.By, st.At.UTC().Format(time.RFC3339), st.Version)
	}
	if st.Leader != "" {
		fmt.Fprintf(w, "leader: %s\n", st.Leader)
	}
	return exitOK
}
