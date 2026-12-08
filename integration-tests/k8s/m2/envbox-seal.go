//go:build ignore

// envbox-seal seals an env as the SDK does (pkg/envbox Seal, M3 PR 4), for
// the sandboxd-kms step's sealed env checks (spb_kms.py). It reads the env,
// one JSON object of names to strings, on stdin, and prints the box,
// base64, on one line. The env never goes in an argument or a file: only
// the box leaves.
//
//	envbox-seal -public-key <base64 DER> -key-arn <arn> -image sha256:<hex>
//	            [-profile sealed] [-owner <owner>] [-command '<JSON argv>']
//
// -command is the create's container_command as a JSON array; none, or
// [], is the image's own program. The box's header names what -command
// measures (pkg/confidential CommandText), the image, the profile and the
// owner, so the step can seal a box for another owner or image on purpose.
//
// For a self-check of the tool itself, before a paid run counts on it
// (m2-eks.sh's local preflight):
//
//	envbox-seal -new-key <file>   a throwaway P-256 key: its private half,
//	                              base64, into <file> (mode 0600); its
//	                              public half printed as -public-key takes it
//	envbox-seal -open <file>      the box on stdin opened with that key: its
//	                              header and env printed as one JSON object
//
// -open is for a box sealed to such a throwaway key only: it prints the
// env it opens.
//
// It is built inside the AerolVM module, with no build tags (spb-setup.sh,
// the M2-on-EKS preflight and the safety tests name the file, which builds
// it despite its ignore tag; -tags ignore would also turn on the standard
// library's own ignored generators, and the build fails) to use
// pkg/envbox; it is not part of AerolVM.
package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/envbox"
)

func main() {
	pub := flag.String("public-key", "", "the env key's public key: base64 of its SubjectPublicKeyInfo (GET /v1/confidential env_key.public_key)")
	keyARN := flag.String("key-arn", "", "the env key's ARN")
	image := flag.String("image", "", "the image's digest, sha256:<hex>")
	profile := flag.String("profile", confidential.ProfileSealed, "the confidential profile")
	owner := flag.String("owner", "", "the sandbox's owner (GET /v1/confidential owner)")
	command := flag.String("command", "", "the container_command, a JSON array; none for the image's own program")
	newKey := flag.String("new-key", "", "make a throwaway P-256 key: its private half into this file, its public half printed")
	openWith := flag.String("open", "", "open the box on stdin with the -new-key private key in this file")
	flag.Parse()
	var err error
	switch {
	case *newKey != "":
		err = makeKey(*newKey, os.Stdout)
	case *openWith != "":
		err = openBox(*openWith, os.Stdin, os.Stdout)
	default:
		err = run(*pub, *keyARN, *image, *profile, *owner, *command, os.Stdin, os.Stdout)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "envbox-seal:", err)
		os.Exit(1)
	}
}

func run(pub, keyARN, image, profile, owner, command string, in io.Reader, out io.Writer) error {
	spki, err := base64.StdEncoding.DecodeString(pub)
	if err != nil {
		return fmt.Errorf("-public-key: %v", err)
	}
	var argv []string
	if command != "" {
		if err := json.Unmarshal([]byte(command), &argv); err != nil {
			return fmt.Errorf("-command: not a JSON array of strings: %v", err)
		}
	}
	raw, err := io.ReadAll(io.LimitReader(in, envbox.MaxBox+1))
	if err != nil {
		return err
	}
	var env map[string]string
	if err := json.Unmarshal(raw, &env); err != nil {
		// The error would quote the input: say only what is wrong.
		return fmt.Errorf("stdin is not one JSON object of names to strings")
	}
	box, err := envbox.Seal(rand.Reader, spki, envbox.Header{KeyARN: keyARN, Image: image, Profile: profile, Owner: owner,
		Command: confidential.CommandText(argv)}, env)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, base64.StdEncoding.EncodeToString(box))
	return err
}

// makeKey writes a new P-256 private key, base64, to path (0600) and
// prints its public half, base64 SubjectPublicKeyInfo, as -public-key and
// GET /v1/confidential's env_key.public_key give it.
func makeKey(path string, out io.Writer) error {
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(k.Bytes())+"\n"), 0o600); err != nil {
		return err
	}
	spki, err := x509.MarshalPKIXPublicKey(k.PublicKey())
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, base64.StdEncoding.EncodeToString(spki))
	return err
}

// opened is what openBox prints: the box's header and its env.
type opened struct {
	KeyARN  string            `json:"key_arn"`
	Image   string            `json:"image"`
	Profile string            `json:"profile"`
	Owner   string            `json:"owner"`
	Command string            `json:"command"`
	Env     map[string]string `json:"env"`
}

// openBox opens the base64 box on in with the private key in path, as the
// guest does with the secret KMS derives for it (ECDH with the box's
// one-time key), and prints its header and env.
func openBox(path string, in io.Reader, out io.Writer) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	d, err := base64.StdEncoding.DecodeString(string(trimSpace(raw)))
	if err != nil {
		return fmt.Errorf("-open: the key file is not base64: %v", err)
	}
	priv, err := ecdh.P256().NewPrivateKey(d)
	if err != nil {
		return fmt.Errorf("-open: %v", err)
	}
	b64, err := io.ReadAll(io.LimitReader(in, 4*envbox.MaxBox))
	if err != nil {
		return err
	}
	box, err := base64.StdEncoding.DecodeString(string(trimSpace(b64)))
	if err != nil {
		return fmt.Errorf("-open: stdin is not one base64 box: %v", err)
	}
	h, err := envbox.ParseHeader(box)
	if err != nil {
		return err
	}
	eph, err := envbox.ParsePublicKey(h.EphemeralKey)
	if err != nil {
		return err
	}
	z, err := priv.ECDH(eph)
	if err != nil {
		return err
	}
	h, env, err := envbox.Open(box, z)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(opened{KeyARN: h.KeyARN, Image: h.Image, Profile: h.Profile, Owner: h.Owner, Command: h.Command, Env: env})
}

// trimSpace drops the newline a file or a pipe ends with.
func trimSpace(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r' || b[len(b)-1] == ' ') {
		b = b[:len(b)-1]
	}
	return b
}
