package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/aerol-ai/microvm/internal/agenttools"
)

// confidentialFlag is --confidential[=sealed|open]. Bare, the sandbox runs
// the profile of the node it lands on.
//
// Set never fails, for the reason sealedEnv.Set does not: the flag package
// quotes a refused value, and a mistyped flag can carry a secret
// (--confidential=TOKEN=...). A bad value is kept as problem, unnamed,
// and reported after the parse.
type confidentialFlag struct {
	on      bool
	profile string
	problem string
}

func (f *confidentialFlag) IsBoolFlag() bool { return true }

func (f *confidentialFlag) String() string {
	switch {
	case !f.on:
		return "false"
	case f.profile == "":
		return "true"
	}
	return f.profile
}

func (f *confidentialFlag) Set(s string) error {
	v := strings.ToLower(strings.TrimSpace(s))
	if b, err := strconv.ParseBool(v); err == nil {
		f.on, f.profile = b, ""
		return nil
	}
	f.on = true
	if !slices.Contains(agenttools.ConfidentialProfiles, v) {
		f.problem = fmt.Sprintf("--confidential takes %s, or no value; the value given is not shown, since it may hold a secret",
			strings.Join(agenttools.ConfidentialProfiles, " or "))
		return nil
	}
	f.profile = v
	return nil
}

// spec is the create's Confidential, nil when the flag is off.
func (f *confidentialFlag) spec() *agenttools.Confidential {
	if !f.on {
		return nil
	}
	return &agenttools.Confidential{Profile: f.profile}
}

// sealedEnv is the repeatable --sealed-env flag: K=V, or K alone to take
// the value from this shell's environment, as `docker run -e K` does, so
// the secret need not sit in argv, the process list or shell history.
//
// Set never fails and no message names an entry: the flag package quotes
// the whole argument in its error, and an argument here may be a secret
// (K=V, or `--sealed-env $TOKEN` where the shell already put the value
// in). The first bad entry is kept by its position and reported after the
// parse.
type sealedEnv struct {
	getenv  func(string) string
	vars    map[string]string
	count   int
	problem string
}

// String lists the names only.
func (s *sealedEnv) String() string {
	names := make([]string, 0, len(s.vars))
	for k := range s.vars {
		names = append(names, k)
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

func (s *sealedEnv) Set(arg string) error {
	s.count++
	name, value, hasValue := strings.Cut(arg, "=")
	name = strings.TrimSpace(name)
	switch {
	case s.problem != "":
		return nil
	case name == "":
		s.problem = fmt.Sprintf("--sealed-env #%d has no name: give NAME=VALUE, or NAME to read it from this shell", s.count)
		return nil
	case !hasValue:
		if value = s.getenv(name); value == "" {
			s.problem = fmt.Sprintf("--sealed-env #%d names a variable that is empty or not set in this shell: export it first, or give NAME=VALUE", s.count)
			return nil
		}
	}
	if s.vars == nil {
		s.vars = map[string]string{}
	}
	s.vars[name] = value
	return nil
}

func (s *sealedEnv) orNil() map[string]string {
	if len(s.vars) == 0 {
		return nil
	}
	return s.vars
}

// bindEnvKeyFile registers --env-key-file, for create and the local MCP
// server.
func bindEnvKeyFile(fs *flag.FlagSet) *string {
	return fs.String("env-key-file", "", "")
}

// maxEnvKeyFile bounds the read: a P-256 public key is under 200 bytes in
// each of its forms, so anything near this is the wrong file.
const maxEnvKeyFile = 16 << 10

// envKey reads the env key's public half from flagPath, or from the file
// AEROLVM_ENV_KEY_FILE names. It is the only source: never a request, a
// tool call or the server, so the SDK's check that the server names this
// same key means something (owner decision 17). nil, nil means none is
// set. The bytes are checked when they are used (microvm.SealEnv).
func (a *app) envKey(flagPath string) ([]byte, error) {
	path, from := strings.TrimSpace(flagPath), "--env-key-file"
	if path == "" {
		path, from = strings.TrimSpace(a.getenv(agenttools.EnvKeyFileVar)), agenttools.EnvKeyFileVar
	}
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, &agenttools.Error{Code: agenttools.CodeInvalidArgument, Message: fmt.Sprintf("%s: %v", from, err)}
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxEnvKeyFile+1))
	switch {
	case err != nil:
		return nil, &agenttools.Error{Code: agenttools.CodeInvalidArgument, Message: fmt.Sprintf("%s: %v", from, err)}
	case len(b) > maxEnvKeyFile:
		return nil, &agenttools.Error{Code: agenttools.CodeInvalidArgument, Message: fmt.Sprintf("%s: %s is too large to be a public key", from, path)}
	case len(bytes.TrimSpace(b)) == 0:
		return nil, &agenttools.Error{Code: agenttools.CodeInvalidArgument, Message: fmt.Sprintf("%s: %s is empty", from, path)}
	}
	return b, nil
}
