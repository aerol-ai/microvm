package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// The mass-death brake's verb (internal/cluster/brake.go, the routes in
// pkg/api/v1/cluster_brake.go), so a runbook needs no raw HTTP.

const brakePath = "/v1/cluster/brake"

// brakeStatus is the fields of GET /v1/cluster/brake the CLI prints. The
// CLI may not import internal/cluster (deps_test.go); --json prints the
// server's whole answer.
type brakeStatus struct {
	Enabled       bool              `json:"enabled"`
	Link          bool              `json:"link"`
	Held          bool              `json:"held"`
	Reason        string            `json:"reason"`
	Since         time.Time         `json:"since"`
	Share         float64           `json:"share"`
	WindowSeconds int               `json:"window_seconds"`
	GraceSeconds  int               `json:"grace_seconds"`
	Workers       int               `json:"workers"`
	Dead          int               `json:"dead"`
	RecentDead    int               `json:"recent_dead"`
	Unheard       int               `json:"unheard"`
	HeldNodes     []brakeHeldNode   `json:"held_nodes"`
	ReleasedUntil time.Time         `json:"released_until"`
	LastRelease   *brakeLastRelease `json:"last_release"`
	Gateways      int               `json:"gateways_reporting"`
	Leader        string            `json:"leader"`
}

type brakeHeldNode struct {
	NodeID string    `json:"node_id"`
	Reason string    `json:"reason"`
	Since  time.Time `json:"since"`
}

type brakeLastRelease struct {
	By     string    `json:"by"`
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
	Until  time.Time `json:"until"`
	Nodes  []string  `json:"nodes"`
}

func runBrake(ctx context.Context, a *app, args []string) int {
	sub := "status"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "status":
		return runBrakeStatus(ctx, a, args)
	case "release":
		return runBrakeRelease(ctx, a, args)
	}
	return a.usageError(nil, "brake", "unknown subcommand %q: expected status or release", sub)
}

func runBrakeStatus(ctx context.Context, a *app, args []string) int {
	fs, c := a.newFlagSet("brake")
	pos, _, err := parseArgs(fs, args)
	if err != nil {
		return a.flagError(c, "brake", err)
	}
	if len(pos) > 0 {
		return a.usageError(c, "brake", "unexpected argument %q", pos[0])
	}
	var raw json.RawMessage
	if err := a.clusterCall(ctx, c, http.MethodGet, brakePath, nil, &raw); err != nil {
		return a.fail(c, err, exitError)
	}
	return a.printBrake(c, raw)
}

func runBrakeRelease(ctx context.Context, a *app, args []string) int {
	fs, c := a.newFlagSet("brake")
	var reason string
	fs.StringVar(&reason, "reason", "", "")
	pos, _, err := parseArgs(fs, args)
	if err != nil {
		return a.flagError(c, "brake", err)
	}
	if len(pos) > 0 {
		return a.usageError(c, "brake", "unexpected argument %q (put the reason in --reason)", pos[0])
	}
	if strings.TrimSpace(reason) == "" {
		return a.usageError(c, "brake", "--reason is required: say why the held moves may go ahead")
	}
	var raw json.RawMessage
	// Not retried: a release that landed is a no-op when sent again inside
	// its window, but a retry after an answer was lost would only hide it.
	if err := a.clusterCall(ctx, c, http.MethodPost, brakePath+"/release", map[string]string{"reason": reason}, &raw); err != nil {
		return a.fail(c, err, exitError)
	}
	return a.printBrake(c, raw)
}

func (a *app) printBrake(c *commonFlags, raw json.RawMessage) int {
	if c.json {
		a.printJSON(raw)
		return exitOK
	}
	var st brakeStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return a.fail(c, fmt.Errorf("could not read the brake status: %w", err), exitError)
	}
	w := a.stdout
	state := "free"
	if st.Held {
		state = "held (" + st.Reason + ")"
		if !st.Since.IsZero() {
			state += " since " + st.Since.UTC().Format(time.RFC3339)
		}
	}
	fmt.Fprintf(w, "brake: %s\n", state)
	rule := "off"
	if st.Enabled {
		rule = fmt.Sprintf("more than %.0f%% of workers dead within %s", st.Share*100, time.Duration(st.WindowSeconds)*time.Second)
	}
	fmt.Fprintf(w, "share rule: %s\n", rule)
	fmt.Fprintf(w, "workers: %d, dead: %d (%d in the window), unheard: %d\n", st.Workers, st.Dead, st.RecentDead, st.Unheard)
	if st.Link {
		fmt.Fprintf(w, "gateways reporting: %d\n", st.Gateways)
	}
	if st.GraceSeconds > 0 {
		fmt.Fprintf(w, "dead-owner grace: %s\n", time.Duration(st.GraceSeconds)*time.Second)
	}
	if len(st.HeldNodes) > 0 {
		held := make([]string, 0, len(st.HeldNodes))
		for _, n := range st.HeldNodes {
			why := n.Reason
			if !n.Since.IsZero() {
				why += " since " + n.Since.UTC().Format(time.RFC3339)
			}
			held = append(held, n.NodeID+" ("+why+")")
		}
		fmt.Fprintf(w, "held: %s\n", strings.Join(held, ", "))
	}
	if r := st.LastRelease; r != nil {
		fmt.Fprintf(w, "last release: by %s until %s: %s\n", r.By, r.Until.UTC().Format(time.RFC3339), r.Reason)
		if len(r.Nodes) > 0 {
			fmt.Fprintf(w, "released nodes: %s\n", strings.Join(r.Nodes, ", "))
		}
	}
	if st.Leader != "" {
		fmt.Fprintf(w, "leader: %s\n", st.Leader)
	}
	return exitOK
}
