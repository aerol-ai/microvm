// Command aerolvm-netprobe is the network probe `aerolvm k8s verify` runs
// in a sealed confidential sandbox (internal/netprobe has the whole
// picture). A sealed guest runs no command the host sends, so the probe is
// the sandbox's own program instead: verify names this command in the
// create, the guest measures it into PCR16, and the program serves one run
// on its port, read through the toolbox port proxy. It tries each address
// verify gives it, all at once, and answers with what it found and an
// attestation document bound to those exact results.
//
//	aerolvm-netprobe serve -port 8790 -key-sha256 <hex> [-max-life 15m]
//	aerolvm-netprobe version
//
// It exits after its one run, or once -max-life passes with none, so a
// probe sandbox whose verify died does not wait for ever (the create's
// destroy_after_exit_for then removes it).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/aerol-ai/microvm/internal/netprobe"
	"github.com/aerol-ai/microvm/internal/version"
)

// Exit codes. exitNoRun is a probe that waited out -max-life: no verify
// came for it.
const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
	exitNoRun = 3
)

// maxMaxLife bounds -max-life: a probe is for one verify run, not a day.
const maxMaxLife = 24 * time.Hour

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, realDeps()))
}

// deps is everything the program does outside itself; tests replace it.
type deps struct {
	listen func(network, addr string) (net.Listener, error)
	probe  *prober
	// wait returns a channel that fires after d: -max-life's clock.
	wait func(d time.Duration) <-chan time.Time
}

func realDeps() deps {
	return deps{listen: net.Listen, probe: realProber(), wait: time.After}
}

func run(args []string, stdout, stderr io.Writer, d deps) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: aerolvm-netprobe serve -port <port> -key-sha256 <hex> [-max-life 15m] | version")
		return exitUsage
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, version.Version)
		return exitOK
	case "serve":
		return serve(args[1:], stderr, d)
	}
	fmt.Fprintf(stderr, "aerolvm-netprobe: unknown command %q (want serve or version)\n", args[0])
	return exitUsage
}

// serveFlags are serve's settings, as netprobe.Command writes them.
type serveFlags struct {
	port      int
	keyDigest string
	maxLife   time.Duration
}

func parseServe(args []string, stderr io.Writer) (serveFlags, error) {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var f serveFlags
	fs.IntVar(&f.port, "port", netprobe.DefaultPort, "the port to serve on, on every address")
	fs.StringVar(&f.keyDigest, "key-sha256", "", "the SHA-256 (hex) of the key a run must carry")
	fs.DurationVar(&f.maxLife, "max-life", netprobe.DefaultMaxLife, "exit after this long if no run came")
	if err := fs.Parse(args); err != nil {
		return f, err
	}
	switch {
	case fs.NArg() > 0:
		return f, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	case f.port <= 0 || f.port > 65535:
		return f, fmt.Errorf("-port %d: want 1 to 65535", f.port)
	case f.maxLife <= 0 || f.maxLife > maxMaxLife:
		return f, fmt.Errorf("-max-life %s: want more than 0 and at most %s", f.maxLife, maxMaxLife)
	}
	if err := netprobe.CheckKeyDigest(f.keyDigest); err != nil {
		return f, fmt.Errorf("-key-sha256: %w", err)
	}
	return f, nil
}

// serve listens on every address (the sealed agent's proxy dials the
// guest's own address, never loopback: cmd/toolboxd sealedProxyHost) and
// serves until its one run is answered or -max-life passes.
func serve(args []string, stderr io.Writer, d deps) int {
	f, err := parseServe(args, stderr)
	if err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(stderr, "aerolvm-netprobe serve:", err)
		}
		return exitUsage
	}
	ln, err := d.listen("tcp", fmt.Sprintf("0.0.0.0:%d", f.port))
	if err != nil {
		fmt.Fprintln(stderr, "aerolvm-netprobe serve:", err)
		return exitError
	}
	s := newServer(f, d.probe, stderr)
	srv := s.httpServer()
	go func() { _ = srv.Serve(ln) }()
	fmt.Fprintf(stderr, "aerolvm-netprobe %s: serving one run on port %d for at most %s\n", version.Version, f.port, f.maxLife)
	code := exitOK
	select {
	case <-s.done:
		fmt.Fprintln(stderr, "aerolvm-netprobe: the run is answered; exiting")
	case <-d.wait(f.maxLife):
		fmt.Fprintf(stderr, "aerolvm-netprobe: no run in %s; exiting\n", f.maxLife)
		code = exitNoRun
	}
	// Shutdown waits for the run's answer to finish going out.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	return code
}
