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
// It is built inside the AerolVM module (spb-setup.sh, which drops the
// ignore tag, and the safety tests with go build) to use pkg/envbox; it is
// not part of AerolVM.
package main

import (
	"crypto/rand"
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
	flag.Parse()
	if err := run(*pub, *keyARN, *image, *profile, *owner, *command, os.Stdin, os.Stdout); err != nil {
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
