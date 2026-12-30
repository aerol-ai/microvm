package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/nodeupgrade"
	"github.com/aerol-ai/microvm/pkg/models"
)

// `sandboxd action-log-gate` shows and lowers a remote cell node's
// command-call gates (#2691), run in the node's pod by its operator:
//
//	kubectl -n <namespace> exec <gateway or worker pod> -c agent -- sandboxd action-log-gate ...
//
// Like `sandboxd identity-floor` it asks the node's own sandboxd, with the
// node's token on its local listener: no other caller may lower a gate
// (internal/service action_log_match.go).

const actionLogGateSubcommand = "action-log-gate"

const actionLogGateUsage = `usage: sandboxd action-log-gate <command> [--env-file PATH]

Run it in a remote cell's gateway or worker pod (container agent). The
node keeps a command-call gate on once it has seen it on for its cell, so
a cell that reports an older version cannot turn a page into a warning.
Lower a gate only for a rollback of the cell below the gate's version on
purpose. See the runbook's "Cell versions down" first: a lowering is
audited.

commands:
  show                                 print the node's cells and each gate:
                                       reported by the cell, latched, held
  lower --gate NAME --ticket ID --yes  delete the gate's latch for the
                                       node's cell (NAME as show prints it)
`

const (
	actionLogGatesPath     = "/v1/action-log/command-gates"
	actionLogGateLowerPath = "/v1/action-log/command-gates/lower"
)

// runActionLogGateCLI runs one command and returns the exit code: 0 done,
// 1 failed or refused, 2 a usage error or a lowering not confirmed.
func runActionLogGateCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stdout, actionLogGateUsage)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	cmd := args[0]
	fs := flag.NewFlagSet("sandboxd action-log-gate "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	envFile := fs.String("env-file", nodeupgrade.DefaultEnvFile, "the node's env file")
	yes := fs.Bool("yes", false, "confirm the lowering")
	gate := fs.String("gate", "", "the gate, as show prints it")
	ticket := fs.String("ticket", "", "the change ticket")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "sandboxd action-log-gate %s: unexpected argument %q\n%s", cmd, fs.Arg(0), actionLogGateUsage)
		return 2
	}
	api := gatewaySignerAPI(*envFile)
	ctx := context.Background()
	switch cmd {
	case "show":
		var view models.ActionLogCommandGatesView
		if err := api.do(ctx, http.MethodGet, actionLogGatesPath, nil, &view); err != nil {
			fmt.Fprintf(stderr, "sandboxd action-log-gate show: %v\n", err)
			return 1
		}
		printActionLogGates(stdout, view)
		return 0
	case "lower":
		req := models.ActionLogCommandGateLowerRequest{Gate: strings.TrimSpace(*gate), Ticket: strings.TrimSpace(*ticket)}
		if req.Gate == "" || req.Ticket == "" {
			fmt.Fprintf(stderr, "sandboxd action-log-gate lower: --gate and --ticket are required (run show for the gates)\n%s", actionLogGateUsage)
			return 2
		}
		if !*yes {
			fmt.Fprintf(stderr, "sandboxd action-log-gate lower: the cell's reported versions then decide how strict this node is with the cell's commands; it is audited. Add --yes to lower\n")
			return 2
		}
		if err := lowerActionLogGate(ctx, api, req, stdout); err != nil {
			fmt.Fprintf(stderr, "sandboxd action-log-gate lower: %v\n", err)
			return 1
		}
		return 0
	}
	fmt.Fprintf(stderr, "sandboxd action-log-gate: unknown command %q\n%s", cmd, actionLogGateUsage)
	return 2
}

// lowerActionLogGate sends the lowering, again when no answer comes: a
// second lowering finds no latch and says so.
func lowerActionLogGate(ctx context.Context, api *localAPI, req models.ActionLogCommandGateLowerRequest, out io.Writer) error {
	fmt.Fprintf(out, "lowering %s (ticket %s)\n", req.Gate, req.Ticket)
	var got models.ActionLogCommandGateLowerResult
	var err error
	for range gatewaySignerTries {
		err = api.do(ctx, http.MethodPost, actionLogGateLowerPath, req, &got)
		var refused *localAPIError
		if err == nil || errors.As(err, &refused) {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("%w (the gate may have been lowered: run sandboxd action-log-gate show)", err)
	}
	fmt.Fprintf(out, "%s: %s\n", map[bool]string{true: "lowered", false: "nothing to lower"}[got.Lowered], got.Message)
	return nil
}

func printActionLogGates(out io.Writer, v models.ActionLogCommandGatesView) {
	fmt.Fprintf(out, "node: %s\n", v.NodeID)
	fmt.Fprintf(out, "cells: %s\n", strings.Join(v.Cells, ", "))
	if v.CellVersionsFrom > 0 {
		fmt.Fprintf(out, "the cell's servers report version %d and up\n", v.CellVersionsFrom)
	}
	for _, g := range v.Gates {
		state := "not latched"
		if g.Latched && g.LatchedAt != nil {
			state = "latched since " + g.LatchedAt.Format(time.RFC3339)
		}
		reported := "off"
		if g.Reported {
			reported = "on"
		}
		line := fmt.Sprintf("gate %s (version %d): the cell reports it %s; %s", g.Name, g.Version, reported, state)
		if g.Held {
			line += "; HELD: the cell reports it off, and this node keeps it on"
		}
		fmt.Fprintln(out, line)
	}
}
