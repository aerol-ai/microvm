package nodeupgrade

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// HostApplyOptions are the inputs of HostApply.
type HostApplyOptions struct {
	// Script is the install.sh to run: the copy built into sandboxd
	// (scripts.InstallSh).
	Script []byte
	// NodeJSON is the saved settings file install.sh wrote.
	NodeJSON string
	// StateDir is where the script is written to run and where the applied
	// hash is recorded.
	StateDir string
	Host     Host
	// Bash runs the script; empty is "bash".
	Bash string
	Out  io.Writer
}

var nodeKeyRe = regexp.MustCompile(`^[a-z0-9_]+$`)

// nodeSettingRe reads install.sh's NODE_SETTINGS table (VARIABLE:--flag:kind).
var nodeSettingRe = regexp.MustCompile(`(?m)^\t[A-Z0-9_]+:(--[a-z0-9-]+):(string|bool|auto)$`)

// HostApply re-renders this node's configuration (§6.3 step 7, §7): it
// runs Script with --config-only, which never downloads or replaces a
// binary, never installs a package and never starts or restarts a service.
// node.json's settings are passed as separate arguments, never inside a
// shell string (§8). On success it records the script's hash as the
// node's host setup.
func HostApply(ctx context.Context, o HostApplyOptions) error {
	if len(o.Script) == 0 {
		return fmt.Errorf("no install.sh is built into this sandboxd")
	}
	args, err := nodeSettingsArgs(o.NodeJSON, o.Script)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(o.StateDir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(o.StateDir, "install-*.sh")
	if err != nil {
		return err
	}
	script := f.Name()
	defer os.Remove(script)
	if _, err := f.Write(o.Script); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	bash := o.Bash
	if bash == "" {
		bash = "bash"
	}
	out, err := o.Host.Run(ctx, bash, append([]string{script, "--config-only"}, args...)...)
	if o.Out != nil {
		_, _ = o.Out.Write(out)
	}
	if err != nil {
		return fmt.Errorf("install.sh --config-only: %w: %s", err, tail(out))
	}
	sum := sha256.Sum256(o.Script)
	return RecordHostSetup(o.StateDir, hex.EncodeToString(sum[:]))
}

// nodeSettingsArgs turns node.json into install.sh flags: each key is its
// flag without the dashes and with "_" for "-" (install.sh's NODE_SETTINGS).
// A key the script has no flag for is left out, so a node.json written by a
// newer install.sh does not fail an older one; install.sh still reads the
// file itself and refuses a format it does not know. No node.json means no
// flags: install.sh then reads the settings back from sandboxd.env.
//
// Whether a flag takes a value comes from its case arm, the same way
// install.sh's parser decides: "shift 2" takes the next argument, any other
// arm is a switch. Two values a switch cannot carry are left out on purpose,
// because leaving the switch out says the same: false, and "auto" for a
// switch whose default depends on other settings (NODE_SETTINGS kind
// "auto", such as ingress_proxy_routing). install.sh saves that one as the
// text "auto" unless a flag set it, and "--ingress-proxy-routing auto" made
// install.sh stop at "Unknown argument: auto" on every --domain node. The
// kind comes from the script's own NODE_SETTINGS table: install.sh's reader
// refuses "auto" for any other setting, and so does host apply. An empty
// string or null is no value, like a
// missing key; install.sh reads an empty value as the default too. A switch
// takes "true" and "false" as text the same as true and false: install.sh's
// reader (read_node_settings) drops the quotes before load_saved_node_settings
// checks the value, so a hand-edited "true" works there, and an upgrade
// must not start failing on it.
//
// Any other value the flag cannot carry ("yes" or 1 for a switch, true for
// a value flag) fails, as it did before switches were told apart. Leaving
// it out would lean on install.sh reading node.json itself, and install.sh
// reads only /etc/sandboxd/node.json: from a file given with --node-json,
// the value would be lost without a word. Every value install.sh itself
// saves fits its flag (TestHostApplyArgsParseInTheRealInstallSh).
func nodeSettingsArgs(path string, script []byte) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var settings map[string]any
	if err := dec.Decode(&settings); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	keys := make([]string, 0, len(settings))
	for k := range settings {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	autoKind := map[string]bool{}
	for _, e := range nodeSettingRe.FindAllSubmatch(script, -1) {
		if string(e[2]) == "auto" {
			autoKind[string(e[1])] = true
		}
	}
	var args []string
	for _, k := range keys {
		if k == "format" {
			continue
		}
		if !nodeKeyRe.MatchString(k) {
			return nil, fmt.Errorf("%s: key %q is not a setting name", path, k)
		}
		flag := "--" + strings.ReplaceAll(k, "_", "-")
		arm, ok := flagArm(script, flag)
		if !ok {
			continue
		}
		takesValue := strings.Contains(arm, "shift 2")
		switch v := settings[k].(type) {
		case bool:
			if takesValue {
				return nil, fmt.Errorf("%s: %s takes a value, not %t", path, k, v)
			}
			// false is left out: most switches have no --no-<flag>, and
			// --no-buildkit-rootless is refused in split mode, where the
			// saved false is not.
			if v {
				args = append(args, flag)
			}
		case string:
			if strings.ContainsAny(v, "\x00\n\r") {
				return nil, fmt.Errorf("%s: %s holds a control character", path, k)
			}
			switch {
			case v == "":
			case takesValue:
				args = append(args, flag, v)
			case v == "true":
				args = append(args, flag)
			case v == "false", v == "auto" && autoKind[flag]:
			default:
				return nil, fmt.Errorf("%s: %s is a switch: it takes true or false, not %q", path, k, v)
			}
		case json.Number:
			if _, err := strconv.ParseInt(v.String(), 10, 64); err != nil {
				return nil, fmt.Errorf("%s: %s is not a whole number", path, k)
			}
			if !takesValue {
				return nil, fmt.Errorf("%s: %s is a switch: it takes true or false, not %s", path, k, v)
			}
			args = append(args, flag, v.String())
		case nil:
		default:
			return nil, fmt.Errorf("%s: %s is not a string, number or true/false", path, k)
		}
	}
	return args, nil
}

// flagArm returns the body of install.sh's case arm for flag, up to its
// ";;", and whether the script has that arm.
func flagArm(script []byte, flag string) (string, bool) {
	_, rest, ok := bytes.Cut(script, []byte("\n\t\t"+flag+")\n"))
	if !ok {
		return "", false
	}
	body, _, _ := bytes.Cut(rest, []byte(";;"))
	return string(body), true
}
