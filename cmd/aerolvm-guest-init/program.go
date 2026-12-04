package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"sort"
	"strings"
)

// What the sandbox runs (plans/security-gaps-m1-m4.md §5.2; M3 design
// F1). The agent is the guest's first process; it starts the sandbox's
// program as any AerolVM sandbox does: argv after its own path
// (cmd/toolboxd startUserCommand). The program is the create's
// container_command, which BOOT measured (PCR16 cmd=), or else the
// image's Entrypoint and Cmd, which the image's digest binds. As on the
// Docker and containerd runtimes, a container_command is the whole argv:
// it replaces Entrypoint and Cmd.
//
// The rest comes from the image's config, the blob whose digest the
// manifest names and the init checked (installImage): its Env, its
// WorkingDir (the agent's folder, so the program's) and its User (the
// agent runs the program as that user, mainUserEnv). A cold start's drive
// holds only the agent, so the first boot saves those fields on the
// encrypted disk (imageConfigPath) and every start reads them from there.

// imageConfigPath is where the first boot saves the image config's
// program fields, on the sandbox's encrypted disk.
const imageConfigPath = "/etc/aerolvm/image-config.json"

// mainUserEnv tells the agent the user to run the program as
// (cmd/toolboxd main_user.go): the image's User as ids (user.go), set by
// the init only.
const mainUserEnv = "SB_TOOLBOX_MAIN_USER"

// reservedEnv reports whether name is one of AerolVM's own: the agent
// reads SB_ and AEROLVM_ names (any case: "aerolvm_export") as its
// settings, such as its profile, parked or pod mode, or a CA to trust. An
// image's Env never sets one; they come from the init alone (the
// measured profile, the host's token and port in agentEnvKeys, the
// program's user).
func reservedEnv(name string) bool {
	u := strings.ToUpper(name)
	return strings.HasPrefix(u, "SB_") || strings.HasPrefix(u, "AEROLVM_")
}

// The bounds on what an image config gives the program (the config blob
// itself is at most maxConfig).
const (
	maxImageArgs    = 1024
	maxImageEnv     = 4096
	maxImageEnvSize = 1 << 20
	maxImageUser    = 256
)

// imageConfig is the program part of an image config ("config" in both
// the OCI and the Docker format).
type imageConfig struct {
	Entrypoint []string `json:"Entrypoint,omitempty"`
	Cmd        []string `json:"Cmd,omitempty"`
	Env        []string `json:"Env,omitempty"`
	WorkingDir string   `json:"WorkingDir,omitempty"`
	User       string   `json:"User,omitempty"`
}

// parseImageConfig reads the program fields of a checked config blob.
func parseImageConfig(raw []byte) (imageConfig, error) {
	var doc struct {
		Config imageConfig `json:"config"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return imageConfig{}, fmt.Errorf("not an image config: %v", err)
	}
	return doc.Config, doc.Config.check()
}

// check takes only what the agent can hand a program as written: no NUL
// anywhere (exec ends a string there), each Env entry NAME=value with a
// name, and bounded sizes. WorkingDir is made absolute, as Docker does.
func (c *imageConfig) check() error {
	argv := append(slices.Clone(c.Entrypoint), c.Cmd...)
	if len(argv) > maxImageArgs {
		return fmt.Errorf("Entrypoint and Cmd: %d arguments, at most %d", len(argv), maxImageArgs)
	}
	for i, a := range argv {
		if strings.IndexByte(a, 0) >= 0 {
			return fmt.Errorf("Entrypoint and Cmd: argument %d holds a NUL byte", i)
		}
	}
	if len(c.Env) > maxImageEnv {
		return fmt.Errorf("Env: %d entries, at most %d", len(c.Env), maxImageEnv)
	}
	size := 0
	for i, kv := range c.Env {
		name, _, ok := strings.Cut(kv, "=")
		if !ok || name == "" || strings.IndexByte(kv, 0) >= 0 {
			return fmt.Errorf("Env: entry %d is not NAME=value", i)
		}
		size += len(kv)
	}
	if size > maxImageEnvSize {
		return fmt.Errorf("Env: %d bytes, at most %d", size, maxImageEnvSize)
	}
	if strings.IndexByte(c.WorkingDir, 0) >= 0 || strings.IndexByte(c.User, 0) >= 0 || len(c.User) > maxImageUser {
		return fmt.Errorf("WorkingDir or User: a NUL byte, or a User over %d bytes", maxImageUser)
	}
	if c.WorkingDir != "" {
		c.WorkingDir = path.Join("/", c.WorkingDir)
	}
	return nil
}

// saveImageConfig writes c on the sandbox's disk for later starts.
func saveImageConfig(root *os.Root, c imageConfig) error {
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return writeInRoot(root, imageConfigPath, bytes.NewReader(raw), 0o644)
}

// loadImageConfig reads what the first boot saved. The sandbox's own
// programs can change that file, as they can any file on their disk. The
// worker cannot read the disk or write what it says, but the disk has no
// integrity check, so the worker can garble it. A file that is gone or
// unreadable gives no image fields and a note that says why: start then
// starts only the agent, never the program as root without its Env.
func loadImageConfig(root *os.Root) (c imageConfig, note string) {
	f, err := root.Open(imageConfigPath[1:])
	if err != nil {
		return imageConfig{}, fmt.Sprintf("no image config saved at %s (%v)", imageConfigPath, err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxConfig+1))
	if err == nil && len(raw) > maxConfig {
		err = errors.New("too big")
	}
	if err == nil {
		err = json.Unmarshal(raw, &c)
	}
	if err == nil {
		err = c.check()
	}
	if err != nil {
		return imageConfig{}, fmt.Sprintf("the image config saved at %s: %v", imageConfigPath, err)
	}
	return c, ""
}

// program is what start runs: the agent's argv (its path, then the
// sandbox's program, if any), its environment and its working folder.
type program struct {
	argv, env []string
	dir       string
}

// program is the sandbox's program for this boot: BOOT's command (the one
// measured), else the image's Entrypoint and Cmd, run as u.
func (c bootConfig) program(img imageConfig, u execUser) program {
	cmd := c.Command
	if len(cmd) == 0 {
		cmd = append(slices.Clone(img.Entrypoint), img.Cmd...)
	}
	return program{argv: append([]string{agentPath}, cmd...), env: c.agentEnv(img, u), dir: img.WorkingDir}
}

// agentEnv is the agent's environment, which the program inherits: HOME,
// TERM and PATH (the image's when it sets them, else u's home, a fixed
// terminal and PATH); the measured profile; with KMS, the cloud identity
// the cloud SDKs read, from what PCR19 measured (the role, the token file
// the agent keeps fresh, and the region, with STS's regional endpoint, so
// an SDK calls the same STS and KMS hosts the sandbox's egress keeps
// open, not the global STS); the image's other Env, in its order, but no
// name set here, no name the host may set and no reserved name
// (reservedEnv); the host's variables (agentEnvKeys only), sorted; and,
// when the image names one, the program's user. Each name once: the first
// value of a name is the one a Go program reads, so a later one could
// never win.
func (c bootConfig) agentEnv(img imageConfig, u execUser) []string {
	imgVal := map[string]string{}
	var imgOrder []string
	for _, kv := range img.Env {
		k, v, _ := strings.Cut(kv, "=")
		if _, ok := imgVal[k]; !ok {
			imgOrder = append(imgOrder, k)
		}
		imgVal[k] = v // a later entry of one name wins, as in Docker
	}
	pick := func(k, def string) string {
		if v, ok := imgVal[k]; ok {
			return v
		}
		return def
	}
	env := []string{"HOME=" + pick("HOME", cmp.Or(u.home, "/")), "TERM=" + pick("TERM", "linux"),
		"PATH=" + pick("PATH", strings.TrimPrefix(agentPATH, "PATH=")), agentProfileEnv + "=" + c.Profile}
	own := map[string]bool{"HOME": true, "TERM": true, "PATH": true}
	if c.KMS != nil {
		env = append(env, "AEROLVM_IDENTITY_TOKEN_FILE="+identityTokenFile,
			"AWS_ROLE_ARN="+c.KMS.RoleARN, "AWS_WEB_IDENTITY_TOKEN_FILE="+identityTokenFile,
			"AWS_REGION="+c.KMS.Region, "AWS_STS_REGIONAL_ENDPOINTS=regional")
	}
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		own[k] = true
	}
	for _, k := range imgOrder {
		if !own[k] && !agentEnvKeys[k] && !reservedEnv(k) {
			env = append(env, k+"="+imgVal[k])
		}
	}
	keys := make([]string, 0, len(c.AgentEnv))
	for k := range c.AgentEnv {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		env = append(env, k+"="+c.AgentEnv[k])
	}
	if u.named {
		env = append(env, mainUserEnv+"="+u.env())
	}
	return env
}
