package firecracker

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// toolboxd-init.sh hands the boot line's aerolvm.cmd word to toolboxd in
// SB_HELD_COMMAND, untouched, and nothing at all when there is none. These
// tests run the real script with /proc/cmdline and toolboxd stood in by
// scratch files, as root_overlay_init_test.go does.

// runInitForToolboxd runs toolboxd-init.sh with cmdline as /proc/cmdline
// and returns what the final toolboxd was started with: its arguments, and
// SB_HELD_COMMAND or "<unset>".
func runInitForToolboxd(t *testing.T, cmdline string) (args, heldCommand string) {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	etc := filepath.Join(dir, "etc")
	for _, d := range []string{bin, etc} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(dir, "toolboxd.out")
	stub := func(name, body string) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	stub("mount", "exit 0\n")
	stub("mkdir", "exit 0\n")
	// --root-overlay is a separate, earlier call; record only the agent's
	// own start.
	stub("toolboxd", `[ "$1" = --root-overlay ] && exit 0
printf 'args=[%s]\n' "$*" > `+out+`
if [ "${SB_HELD_COMMAND+set}" = set ]; then printf '%s' "$SB_HELD_COMMAND" >> `+out+`; else printf '<unset>' >> `+out+`; fi
`)
	cmdlineFile := filepath.Join(dir, "cmdline")
	if err := os.WriteFile(cmdlineFile, []byte(cmdline+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	script := string(toolboxdInitScript)
	script = strings.ReplaceAll(script, "/proc/cmdline", cmdlineFile)
	script = strings.ReplaceAll(script, "/usr/local/bin/toolboxd", filepath.Join(bin, "toolboxd"))
	script = strings.ReplaceAll(script, "/etc/", etc+"/")
	cmd := exec.Command(sh, "-c", script)
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("toolboxd-init.sh: %v\n%s", err, b)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("toolboxd never started: %v", err)
	}
	args, held, _ := strings.Cut(string(raw), "\n")
	return args, held
}

func TestToolboxdInitHandsTheCommandToToolboxd(t *testing.T) {
	const kernel = "console=ttyS0 reboot=k panic=1 pci=off nomodules quiet ipv6.disable_ipv6=1 " +
		"ip=172.16.0.2::172.16.0.1:255.255.255.252::eth0:off init=/usr/local/bin/toolboxd-init"
	encoded, err := encodeGuestCommand(trickyCommand)
	if err != nil {
		t.Fatal(err)
	}
	withCommand, err := withGuestCommand(kernel, trickyCommand)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		cmdline  string
		wantHeld string
	}{
		{name: "no command: nothing set", cmdline: kernel, wantHeld: "<unset>"},
		{name: "a command: its word, as it is", cmdline: withCommand, wantHeld: encoded},
		{name: "with the root overlay too", cmdline: withCommand + " " + rootOverlayBootArg, wantHeld: encoded},
		{name: "only the exact name counts", cmdline: kernel + " xaerolvm.cmd=" + encoded + " aerolvm.cmdx=" + encoded, wantHeld: "<unset>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args, held := runInitForToolboxd(t, tc.cmdline)
			// toolboxd gets no arguments either way: the command reaches
			// it in the env, never through the shell's word splitting.
			if args != "args=[]" {
				t.Fatalf("toolboxd started with %s, want no arguments", args)
			}
			if held != tc.wantHeld {
				t.Fatalf("SB_HELD_COMMAND = %q, want %q", held, tc.wantHeld)
			}
			if held == encoded {
				argv, _ := bootLineCommand(t, guestCommandBootArg+"="+held)
				if !slices.Equal(argv, trickyCommand) {
					t.Fatalf("the command toolboxd gets decodes to %q, want %q", argv, trickyCommand)
				}
			}
		})
	}
}

// The init still ends by exec-ing toolboxd with no arguments, the line it
// has always ended with.
func TestToolboxdInitStillExecsToolboxdLast(t *testing.T) {
	lines := strings.Split(strings.TrimSpace(string(toolboxdInitScript)), "\n")
	if last := lines[len(lines)-1]; last != "exec /usr/local/bin/toolboxd" {
		t.Fatalf("last line %q", last)
	}
}
