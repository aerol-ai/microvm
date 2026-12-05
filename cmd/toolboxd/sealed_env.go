package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"syscall"

	"github.com/aerol-ai/microvm/cmd/toolboxd/sandboxenv"
	"github.com/aerol-ai/microvm/pkg/envbox"
)

// The sealed env of a confidential sandbox (M3; pkg/envbox). The SDK
// seals the create's env to the customer's env key; the measured init
// opens it with KMS and hands it to the agent in a sealed memfd it
// inherits, whose number sealedEnvFDEnv names. The agent reads it once,
// before the program starts, into the sandbox env store, so the program
// and every later child get it as any sandbox's env (sandboxenv). It is
// never written to a file or logged, and the host cannot change it
// (OnSetEnv takes no env on a confidential guest).

// sealedEnvFDEnv is the memfd's number (cmd/aerolvm-guest-init
// sealedEnvFDEnv); integration-tests/safety keeps the two equal.
const sealedEnvFDEnv = "SB_TOOLBOX_SEALED_ENV_FD"

// sealedEnvErr is a sealed env the agent could not load: the program
// does not start without the env its create sealed for it.
var sealedEnvErr error

// openSealedEnvFD turns the memfd's number into a file, close-on-exec
// from here on so no child inherits it. The tests replace it.
var openSealedEnvFD = func(fd int) (*os.File, error) {
	syscall.CloseOnExec(fd)
	f := os.NewFile(uintptr(fd), "sealed-env")
	if f == nil {
		return nil, errors.New("not an open file")
	}
	return f, nil
}

// takeSealedEnv loads a confidential guest's sealed env into store and
// drops sealedEnvFDEnv from the agent's environment, so no child sees it.
// Only a confidential guest's measured init sets the name
// (agentSettingsFromInit); anywhere else it could come from an image's or
// a create's env, so it is left alone, unread. The error names neither a
// name nor a value of the env.
func takeSealedEnv(getenv func(string) string, unsetenv func(string) error, store *sandboxenv.Store) error {
	if !agentSettingsFromInit(getenv) {
		return nil
	}
	raw := getenv(sealedEnvFDEnv)
	_ = unsetenv(sealedEnvFDEnv)
	if raw == "" {
		return nil
	}
	fd, err := strconv.Atoi(raw)
	if err != nil || fd < 3 {
		return fmt.Errorf("%s=%q: not the number of an inherited file", sealedEnvFDEnv, raw)
	}
	f, err := openSealedEnvFD(fd)
	if err != nil {
		return fmt.Errorf("the sealed env: %w", err)
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, envbox.MaxBox+1))
	defer clear(body)
	if err != nil {
		return fmt.Errorf("the sealed env: %w", err)
	}
	if len(body) > envbox.MaxBox {
		return fmt.Errorf("the sealed env is over %d bytes", envbox.MaxBox)
	}
	env, err := envbox.ParseEnv(body)
	if err != nil {
		return err
	}
	if _, err := store.Replace(env); err != nil {
		return fmt.Errorf("the sealed env: %w", err)
	}
	return nil
}
