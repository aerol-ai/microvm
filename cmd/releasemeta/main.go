// Command releasemeta prints release.json for the current tree: the
// pkg/release fields every release ships beside its binaries
// (plans/kubectl-style-cluster-ops.md §6.5). release.yml runs it, so the
// published file always matches the code it describes:
//
//	go run ./cmd/releasemeta -version v0.7.0 -install-script dist/install.sh -o dist/release.json
//
// Where each field comes from:
//
//   - version: -version, else $VERSION (release.yml's tag).
//   - upgrade_from_min, host_setup_needs_network: policy.go, overridable
//     with -upgrade-from-min and -host-setup-needs-network.
//   - one_way_migrations: store.OneWayMigrations, the finalize-gated schema
//     migrations this tree's store knows.
//   - host_setup_sha256: the SHA-256 of -install-script.
//   - egress_gateway_protocol: egress.ProtocolVersion and the version below
//     it, both of which the gateway accepts.
//   - fsm_ops_version: the fsmOpsVersion constant, read from the source of
//     -cluster-dir. Importing internal/cluster for one integer would build
//     Raft, gossip and the rest of the server into a release helper.
//   - firecracker_files: true with -firecracker-dir, once every file of
//     internal/nodeupgrade FirecrackerPins is in that folder with its
//     pinned SHA-256 (cmd/releasefirecracker writes them first).
//
// With -prior-releases it first checks upgrade_from_min against the
// earlier releases' release.json files and fails when it would break a
// managed cell's pinned data plane (checkPinFloor, #2036).
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"

	"github.com/aerol-ai/microvm/internal/egress"
	"github.com/aerol-ai/microvm/internal/nodeupgrade"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/release"
)

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

func run(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("releasemeta", flag.ContinueOnError)
	fs.SetOutput(stderr)
	version := fs.String("version", getenv("VERSION"), "release tag (default $VERSION)")
	upgradeFrom := fs.String("upgrade-from-min", upgradeFromMin, "oldest version that may upgrade straight to this one")
	needsNetwork := fs.Bool("host-setup-needs-network", hostSetupNeedsNetwork, "the release's host changes need packages or network access")
	installScript := fs.String("install-script", "scripts/install.sh", "the install.sh this release ships")
	clusterDir := fs.String("cluster-dir", "internal/cluster", "source directory holding the fsmOpsVersion constant")
	fcDir := fs.String("firecracker-dir", "", "folder holding the Firecracker files cmd/releasefirecracker wrote; release.json then says the release ships them")
	priorDir := fs.String("prior-releases", "", "folder holding the earlier releases' release.json files; fail if upgrade_from_min breaks a pinned data plane (checkPinFloor)")
	breaksPin := fs.Bool("upgrade-from-min-breaks-pin", upgradeFromMinBreaksPin, "let upgrade_from_min break a pinned data plane, with a warning (needs the owner's sign-off)")
	out := fs.String("o", "", "write release.json here instead of stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "releasemeta: unexpected arguments %v\n", fs.Args())
		return 2
	}
	if *priorDir != "" {
		fsmOps, err := readIntConst(*clusterDir, "fsmOpsVersion")
		if err == nil {
			err = checkPinFloor(*version, *upgradeFrom, fsmOps, *priorDir, *breaksPin, stderr)
		}
		if err != nil {
			fmt.Fprintf(stderr, "releasemeta: %v\n", err)
			return 1
		}
	}

	data, err := build(*version, *upgradeFrom, *needsNetwork, *installScript, *clusterDir, *fcDir)
	if err != nil {
		fmt.Fprintf(stderr, "releasemeta: %v\n", err)
		return 1
	}
	if *out == "" {
		if _, err := stdout.Write(data); err != nil {
			fmt.Fprintf(stderr, "releasemeta: %v\n", err)
			return 1
		}
		return 0
	}
	if err := os.WriteFile(*out, data, 0o644); err != nil {
		fmt.Fprintf(stderr, "releasemeta: %v\n", err)
		return 1
	}
	return 0
}

func build(version, upgradeFrom string, needsNetwork bool, installScript, clusterDir, fcDir string) ([]byte, error) {
	script, err := os.ReadFile(installScript)
	if err != nil {
		return nil, fmt.Errorf("read install script: %w", err)
	}
	sum := sha256.Sum256(script)
	fsmOps, err := readIntConst(clusterDir, "fsmOpsVersion")
	if err != nil {
		return nil, err
	}
	fcFiles := false
	if fcDir != "" {
		if err := checkFirecrackerFiles(fcDir); err != nil {
			return nil, err
		}
		fcFiles = true
	}
	return release.Marshal(release.Metadata{
		Version:               version,
		UpgradeFromMin:        upgradeFrom,
		OneWayMigrations:      store.OneWayMigrations(),
		HostSetupSHA256:       hex.EncodeToString(sum[:]),
		HostSetupNeedsNetwork: needsNetwork,
		EgressGatewayProtocol: gatewayProtocols(egress.ProtocolVersion),
		FSMOpsVersion:         fsmOps,
		FirecrackerFiles:      fcFiles,
	})
}

// gatewayProtocols lists the versions a sandboxd speaking current accepts:
// current and the one before it (internal/egress negotiate), lowest first.
func gatewayProtocols(current int) []int {
	if current <= 1 {
		return []int{current}
	}
	return []int{current - 1, current}
}

// firecrackerPins are the files -firecracker-dir must hold; a test swaps in
// pins of its own files.
var firecrackerPins = nodeupgrade.FirecrackerPins

// checkFirecrackerFiles makes sure dir holds every Firecracker file this
// tree pins, each with its pinned SHA-256, before release.json says the
// release ships them: `aerolvm upgrade` trusts that line to carry them.
func checkFirecrackerFiles(dir string) error {
	for _, pin := range firecrackerPins() {
		files := pin.Files()
		names := make([]string, 0, len(files))
		for name := range files {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			got, err := fileSHA256(filepath.Join(dir, name))
			if err != nil {
				return fmt.Errorf("-firecracker-dir %s: %w (cmd/releasefirecracker writes it)", dir, err)
			}
			if got != files[name] {
				return fmt.Errorf("-firecracker-dir %s: %s has SHA-256 %s, and the pin is %s", dir, name, got, files[name])
			}
		}
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
