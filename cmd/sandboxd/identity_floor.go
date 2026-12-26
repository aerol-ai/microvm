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

// `sandboxd identity-floor` is the break-glass reset of a remote cell
// node's identity floor (#2228), run in the node's pod by its operator:
//
//	kubectl -n <namespace> exec <gateway or worker pod> -c agent -- sandboxd identity-floor ...
//
// Like `sandboxd gateway-signer` it asks the node's own sandboxd, with the
// node's token on its local listener: no other caller may reset the floor
// (internal/service identity_floor_reset.go).

const identityFloorSubcommand = "identity-floor"

const identityFloorUsage = `usage: sandboxd identity-floor <command> [--env-file PATH]

Run it in a remote cell's gateway or worker pod (container agent), after a
restore left the node waiting on its identity floor. See the runbook's
"Identity floor reset" first: a reset weakens a guard on purpose, is
audited, pages, and is allowed once an hour per node.

commands:
  show                            print the node's floor, what its sources
                                  serve now, and the reset allowed now
  reset --from V:SHA --to V:SHA --ticket ID --yes
                                  move the floor from the one named to the
                                  one named, both exactly as show prints
                                  them. --to 0 (a worker only) lets the
                                  worker take "no approved file" again.
      [--rotate-approval-key ID]  on a gateway, required: the current
                                  approval key, which the reset replaces
`

const (
	identityFloorPath      = "/v1/identity/floor"
	identityFloorResetPath = "/v1/identity/floor/reset"
)

// runIdentityFloorCLI runs one command and returns the exit code: 0 done,
// 1 failed or refused, 2 a usage error or a reset not confirmed.
func runIdentityFloorCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stdout, identityFloorUsage)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	cmd := args[0]
	fs := flag.NewFlagSet("sandboxd identity-floor "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	envFile := fs.String("env-file", nodeupgrade.DefaultEnvFile, "the node's env file")
	yes := fs.Bool("yes", false, "confirm the reset")
	from := fs.String("from", "", "the node's floor now, as show prints it")
	to := fs.String("to", "", "the floor after, as show prints it")
	ticket := fs.String("ticket", "", "the change ticket")
	key := fs.String("rotate-approval-key", "", "a gateway's current approval key")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "sandboxd identity-floor %s: unexpected argument %q\n%s", cmd, fs.Arg(0), identityFloorUsage)
		return 2
	}
	api := gatewaySignerAPI(*envFile)
	ctx := context.Background()
	switch cmd {
	case "show":
		var view models.IdentityFloorView
		if err := api.do(ctx, http.MethodGet, identityFloorPath, nil, &view); err != nil {
			fmt.Fprintf(stderr, "sandboxd identity-floor show: %v\n", err)
			return 1
		}
		printIdentityFloor(stdout, view)
		return 0
	case "reset":
		req := models.IdentityFloorResetRequest{From: strings.TrimSpace(*from), To: strings.TrimSpace(*to), Ticket: strings.TrimSpace(*ticket), RotateApprovalKey: strings.TrimSpace(*key)}
		if req.From == "" || req.To == "" || req.Ticket == "" {
			fmt.Fprintf(stderr, "sandboxd identity-floor reset: --from, --to and --ticket are required (run show for the values)\n%s", identityFloorUsage)
			return 2
		}
		if !*yes {
			fmt.Fprintf(stderr, "sandboxd identity-floor reset: this weakens the node's identity guard on purpose; it is audited, pages, and is allowed once an hour. Add --yes to reset\n")
			return 2
		}
		if err := resetIdentityFloor(ctx, api, req, stdout); err != nil {
			fmt.Fprintf(stderr, "sandboxd identity-floor reset: %v\n", err)
			return 1
		}
		return 0
	}
	fmt.Fprintf(stderr, "sandboxd identity-floor: unknown command %q\n%s", cmd, identityFloorUsage)
	return 2
}

// resetIdentityFloor sends the reset, again when no answer comes: each
// send names the same floors, and the node answers a reset it already
// made as done again, so a send that landed makes the next one write
// nothing.
func resetIdentityFloor(ctx context.Context, api *localAPI, req models.IdentityFloorResetRequest, out io.Writer) error {
	fmt.Fprintf(out, "resetting the identity floor from %s to %s (ticket %s)\n", req.From, req.To, req.Ticket)
	var got models.IdentityFloorResetResult
	var err error
	for range gatewaySignerTries {
		err = api.do(ctx, http.MethodPost, identityFloorResetPath, req, &got)
		var refused *localAPIError
		if err == nil || errors.As(err, &refused) {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("%w (the floor may have been reset: run sandboxd identity-floor show; to finish it, run the same reset again)", err)
	}
	if got.Again {
		fmt.Fprintf(out, "already done: %s\n", got.Message)
		return nil
	}
	fmt.Fprintf(out, "reset: %s\n", got.Message)
	if len(got.NotAnswered) > 0 {
		fmt.Fprintf(out, "gateways that did not answer: %s\n", strings.Join(got.NotAnswered, ", "))
	}
	return nil
}

func printIdentityFloor(out io.Writer, v models.IdentityFloorView) {
	fmt.Fprintf(out, "node: %s %s\n", v.Node, v.NodeID)
	fmt.Fprintf(out, "floor: %s\n", v.Floor)
	inUse := "none"
	if v.InUse != 0 {
		inUse = fmt.Sprintf("version %d", v.InUse)
	}
	fmt.Fprintf(out, "waiting: %t; in use: %s\n", v.Waiting, inUse)
	for _, s := range v.Sources {
		switch {
		case s.Error != "":
			fmt.Fprintf(out, "source %s: no answer (%s)\n", s.Name, s.Error)
		case s.Refusal != "":
			fmt.Fprintf(out, "source %s: serves %s, refused (%s)\n", s.Name, s.Serves, s.Refusal)
		default:
			fmt.Fprintf(out, "source %s: serves %s\n", s.Name, s.Serves)
		}
	}
	if v.ApprovalKeyID != "" {
		fmt.Fprintf(out, "approval key: %s\n", v.ApprovalKeyID)
	}
	if v.LastResetAt != nil {
		fmt.Fprintf(out, "last reset: %s\n", v.LastResetAt.Format(time.RFC3339))
	}
	if v.NextResetAt != nil {
		fmt.Fprintf(out, "next reset allowed from: %s\n", v.NextResetAt.Format(time.RFC3339))
	}
	if !v.ResetAllowed {
		fmt.Fprintf(out, "reset: not allowed now: %s\n", v.Reason)
		return
	}
	fmt.Fprintf(out, "reset: allowed now. Read the runbook's \"Identity floor reset\" first, then:\n  %s\n", v.Command)
}
