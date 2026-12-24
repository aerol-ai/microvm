// Command aerolvm-fleet-ticket makes a lab region key and signs fleet
// tickets with it (pkg/fleetticket; plans/managed-sandbox-plane.md Phase 5
// item 6), for tests and labs. Aerol's fleet manager signs real tickets
// with the region's AWS KMS key, which never leaves KMS; this tool's key
// is a file, so it is for a lab cell only.
//
//	aerolvm-fleet-ticket -genkey <private key file>
//	    Makes a key: the private key goes to the file (PKCS#8 PEM, mode
//	    0600, never over an existing file), and the cell's
//	    SB_FLEET_TICKET_KEY value to stdout: base64 of the public key's
//	    DER, the form AWS KMS GetPublicKey gives.
//
//	aerolvm-fleet-ticket -key <private key file> -cell <cell> -action <action>
//	    -actor <who> -reason <why> [-life 2m] [-body <file> | -body-sha256 <hex>]
//	    <METHOD> <path?query>
//	    Prints the Authorization header value ("Bearer avmft_...") for that
//	    one request. The path is as the request sends it, query included.
//	    -body names the file whose exact bytes the request sends; with
//	    neither body flag the request has none. -body-sha256 is for a
//	    release file upload, whose path names the same hash.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"time"

	"github.com/aerol-ai/microvm/pkg/fleetticket"
)

func main() { os.Exit(mainCode(os.Args[1:], os.Stdout, os.Stderr, time.Now)) }

const usageLine = "usage: aerolvm-fleet-ticket -genkey <key file> | -key <key file> -cell <cell> -action <action> -actor <who> -reason <why> [-life 2m] [-body <file> | -body-sha256 <hex>] <METHOD> <path?query>"

func mainCode(args []string, stdout, stderr io.Writer, now func() time.Time) int {
	fs := flag.NewFlagSet("aerolvm-fleet-ticket", flag.ContinueOnError)
	fs.SetOutput(stderr)
	genkey := fs.String("genkey", "", "make a key: write the private key to this file and print SB_FLEET_TICKET_KEY")
	keyFile := fs.String("key", "", "sign with the private key in this file (PKCS#8 PEM)")
	cell := fs.String("cell", "", "the cell's SB_FLEET_CELL_ID")
	action := fs.String("action", "", "the route's action, as internal/routetable names it (node.drain)")
	actor := fs.String("actor", "", "the person the call is for")
	reason := fs.String("reason", "", "why")
	life := fs.Duration("life", 2*time.Minute, "how long the ticket lives, at most 5m")
	bodyFile := fs.String("body", "", "the file whose exact bytes the request sends")
	bodySum := fs.String("body-sha256", "", "the body's SHA-256, hex, for an upload named by it")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	switch {
	case *genkey != "" && *keyFile == "" && fs.NArg() == 0:
		return report(stderr, genKey(*genkey, stdout))
	case *genkey == "" && *keyFile != "" && fs.NArg() == 2:
		bearer, err := sign(*keyFile, fs.Arg(0), fs.Arg(1), *bodyFile, *bodySum, fleetticket.Issue{
			Cell: *cell, Action: *action, Actor: *actor, Reason: *reason, Now: now(), Life: *life,
		})
		if err != nil {
			return report(stderr, err)
		}
		_, err = fmt.Fprintln(stdout, "Bearer "+bearer)
		return report(stderr, err)
	}
	fmt.Fprintln(stderr, usageLine)
	return 2
}

func report(stderr io.Writer, err error) int {
	if err == nil {
		return 0
	}
	fmt.Fprintln(stderr, "aerolvm-fleet-ticket:", err)
	return 1
}

// genKey writes a new private key to path and prints its public key in
// the SB_FLEET_TICKET_KEY form.
func genKey(path string, stdout io.Writer) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, base64.StdEncoding.EncodeToString(pubDER))
	return err
}

// sign reads the key and makes the ticket for method and target.
func sign(keyFile, method, target, bodyFile, bodySum string, in fleetticket.Issue) (string, error) {
	key, err := readKey(keyFile)
	if err != nil {
		return "", err
	}
	u, err := url.ParseRequestURI(target)
	if err != nil || u.Host != "" || u.Scheme != "" {
		return "", fmt.Errorf("the path %q is not a request path (/v1/...)", target)
	}
	var sum [sha256.Size]byte
	switch {
	case bodyFile != "" && bodySum != "":
		return "", errors.New("give -body or -body-sha256, not both")
	case bodyFile != "":
		b, err := os.ReadFile(bodyFile) // #nosec G304 -- the operator names the file
		if err != nil {
			return "", err
		}
		sum = sha256.Sum256(b)
	case bodySum != "":
		b, err := hex.DecodeString(bodySum)
		if err != nil || len(b) != sha256.Size {
			return "", errors.New("-body-sha256 must be 64 hex digits")
		}
		copy(sum[:], b)
	default:
		sum = sha256.Sum256(nil)
	}
	id, err := fleetticket.NewID()
	if err != nil {
		return "", err
	}
	issued := in.Now.Truncate(time.Second)
	return fleetticket.Sign(key, fleetticket.Ticket{
		ID: id, IssuedAt: issued, ExpiresAt: issued.Add(in.Life),
		Cell: in.Cell, Action: in.Action, Method: method, Path: fleetticket.RequestPath(u), BodySHA256: sum,
		Actor: in.Actor, Reason: in.Reason,
	})
}

// readKey reads a PKCS#8 PEM Ed25519 private key.
func readKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- the operator names the file
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("the key file is not a PKCS#8 PEM private key")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("a %T key; fleet tickets are Ed25519", k)
	}
	return priv, nil
}
