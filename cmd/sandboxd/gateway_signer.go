package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/nodeupgrade"
	"github.com/aerol-ai/microvm/pkg/models"
)

// `sandboxd gateway-signer` is a remote cell's operator step on the
// gateways' signing state (internal/gatewaysigner), run in a gateway's pod:
//
//	kubectl -n <namespace> exec <gateway pod> -c agent -- sandboxd gateway-signer ...
//
// It asks the gateway's own sandboxd, with the node's token on its local
// listener, as `sandboxd key rotate` does: the running signer knows the
// generation the cell published, which a tool that wrote the Secret by
// itself would not (internal/service gateway_approval_key.go). The token
// and the listener come from the node's env files, as the pod's start
// script loads them, with the process's own env over them.

const gatewaySignerSubcommand = "gateway-signer"

const gatewaySignerUsage = `usage: sandboxd gateway-signer <command> [--env-file PATH]

Run it in a remote cell's gateway pod (container agent).

commands:
  approval-key                    print the approval key the gateways sign
                                  API token records with
  rotate-approval-key --yes       replace the approval key. Every API token
                                  the gateways made before stops working on
                                  every node: make new ones after.
      [--if-current ID]           rotate only while key ID is current
                                  (default: the key it reads first)
`

// gatewaySignerTries bounds a rotate's sends when no answer comes back:
// each names the same key, so a send that did land makes the next one
// change nothing.
const gatewaySignerTries = 3

// gatewaySignerGetenv is the process's env; tests replace it.
var gatewaySignerGetenv = os.Getenv

const (
	gatewaySignerKeyPath    = "/v1/cluster/gateway-signer/approval-key"
	gatewaySignerRotatePath = "/v1/cluster/gateway-signer/approval-key/rotate"
)

// runGatewaySignerCLI runs one command and returns the exit code: 0 done,
// 1 failed, 2 a usage error or a rotate not confirmed.
func runGatewaySignerCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stdout, gatewaySignerUsage)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	cmd := args[0]
	fs := flag.NewFlagSet("sandboxd gateway-signer "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	envFile := fs.String("env-file", nodeupgrade.DefaultEnvFile, "the node's env file")
	yes := fs.Bool("yes", false, "confirm the rotation")
	ifCurrent := fs.String("if-current", "", "the approval key to replace")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "sandboxd gateway-signer %s: unexpected argument %q\n%s", cmd, fs.Arg(0), gatewaySignerUsage)
		return 2
	}
	api := gatewaySignerAPI(*envFile)
	ctx := context.Background()
	switch cmd {
	case "approval-key":
		var key models.GatewayApprovalKey
		if err := api.do(ctx, http.MethodGet, gatewaySignerKeyPath, nil, &key); err != nil {
			fmt.Fprintf(stderr, "sandboxd gateway-signer approval-key: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "approval key %s (signing state generation %d)\n", key.KeyID, key.Generation)
		return 0
	case "rotate-approval-key":
		if !*yes {
			fmt.Fprintf(stderr, "sandboxd gateway-signer rotate-approval-key: every API token the gateways made stops working on every node; add --yes to rotate\n")
			return 2
		}
		if err := rotateApprovalKey(ctx, api, strings.TrimSpace(*ifCurrent), stdout); err != nil {
			fmt.Fprintf(stderr, "sandboxd gateway-signer rotate-approval-key: %v\n", err)
			return 1
		}
		return 0
	}
	fmt.Fprintf(stderr, "sandboxd gateway-signer: unknown command %q\n%s", cmd, gatewaySignerUsage)
	return 2
}

// rotateApprovalKey replaces want, or the key it reads first when want is
// empty, and says what changed.
func rotateApprovalKey(ctx context.Context, api *localAPI, want string, out io.Writer) error {
	at := ""
	if want == "" {
		var cur models.GatewayApprovalKey
		if err := api.do(ctx, http.MethodGet, gatewaySignerKeyPath, nil, &cur); err != nil {
			return err
		}
		want, at = cur.KeyID, fmt.Sprintf(" (generation %d)", cur.Generation)
	}
	// The key this call replaces, printed before anything is sent: if no
	// answer comes, it is the one to check, and to name in a re-run.
	fmt.Fprintf(out, "rotating approval key %s%s\n", want, at)
	var got models.GatewayApprovalKey
	var err error
	for range gatewaySignerTries {
		err = api.do(ctx, http.MethodPost, gatewaySignerRotatePath, models.RotateGatewayApprovalKeyRequest{IfCurrent: want}, &got)
		var refused *localAPIError
		if err == nil || errors.As(err, &refused) {
			// An answer: a refusal says why, and sending it again would
			// get the same.
			break
		}
	}
	if err != nil {
		return fmt.Errorf("%w (approval key %s may have been rotated: run sandboxd gateway-signer approval-key; if it still shows %s, run this again with --if-current %s)", err, want, want, want)
	}
	if !got.Rotated {
		// A try before this one may have rotated it, its answer lost.
		fmt.Fprintf(out, "approval key %s is no longer current: key %s is (generation %d). This call wrote nothing: an earlier try, or another rotation, replaced it.\n", want, got.KeyID, got.Generation)
		return nil
	}
	fmt.Fprintf(out, "approval key rotated: %s replaced %s (generation %d).\n", got.KeyID, got.PreviousKeyID, got.Generation)
	fmt.Fprintln(out, "Every API token the gateways made before this stops working: make new ones.")
	return nil
}

// gatewaySignerAPI is this node's sandboxd, as the env files and the
// process's env name it.
func gatewaySignerAPI(envFile string) *localAPI {
	env := map[string]string{}
	for _, p := range nodeupgrade.NodeEnvFiles(envFile) {
		m, err := nodeupgrade.ReadEnvFile(p)
		if err != nil {
			continue
		}
		for k, v := range m {
			env[k] = v
		}
	}
	get := func(k string) string {
		if v := gatewaySignerGetenv(k); v != "" {
			return v
		}
		return env[k]
	}
	return &localAPI{base: config.LocalAdminURLFromEnv(get), pat: strings.TrimSpace(get("SB_PAT_TOKEN")), http: &http.Client{Timeout: stopGuardTimeout}}
}
