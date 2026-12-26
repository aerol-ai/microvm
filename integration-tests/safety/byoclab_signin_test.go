package safety

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/identity"
)

// The BYOC lab's signin and signin-pending steps each propose an identity
// file on cell A, made from the install's file by a line of lab.sh. The
// cell refuses a file that does not parse, and the step then stops. The
// first live run of signin-pending (#2258) stopped there: dex2's display
// name held the proposal id and came to 44 characters, over the limit of
// 40. These tests run lab.sh's own lines offline, with the longest id a run
// makes, and parse what they write the way the cell does.

// labProposalIDDigits is the length of `date +%s` until the year 2286: the
// longest proposal id a run makes is its step's prefix and ten digits.
const labProposalIDDigits = 10

func TestByocLabSigninProposalsParse(t *testing.T) {
	needTools(t, "sed", "python3")
	raw, err := os.ReadFile(filepath.Join(integrationDir(t), "byoc-lab", "lab.sh"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	const issuer = "https://dex.byoc.test/dex"

	// The install's file: identity_file's heredoc.
	install := labBetween(t, src, "cat >\"$sd/identity.yaml\" <<IDENTITY\n", "\nIDENTITY\n") + "\n"
	install = strings.ReplaceAll(install, "$dex_issuer", issuer)
	base, err := identity.Parse([]byte(install))
	if err != nil {
		t.Fatalf("the install's identity file does not parse: %v", err)
	}

	for _, step := range []struct {
		fn      string
		issuers int
	}{
		{fn: "check_signin", issuers: 1},
		{fn: "check_signin_pending", issuers: 2},
	} {
		t.Run(step.fn, func(t *testing.T) {
			body := labBetween(t, src, "\n"+step.fn+"() {\n", "\n}\n")
			m := regexp.MustCompile(`id="([a-z0-9-]+)\$\(date \+%s\)"`).FindStringSubmatch(body)
			if m == nil {
				t.Fatalf("%s makes no id the way this test reads it", step.fn)
			}
			id := m[1] + strings.Repeat("9", labProposalIDDigits)
			gen := labProposalLines(t, body)
			sd := t.TempDir()
			if err := os.WriteFile(filepath.Join(sd, "identity.yaml"), []byte(install), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("bash", "-c", "set -u\n"+gen)
			cmd.Env = append(os.Environ(), "sd="+sd, "id="+id, "dex_issuer="+issuer)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("lab.sh's lines failed: %v\n%s", err, out)
			}
			proposed, err := os.ReadFile(filepath.Join(sd, "identity-"+id+".yaml"))
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := identity.Parse(proposed)
			if err != nil {
				t.Fatalf("with id %q (%d characters) the proposed file does not parse: %v\n%s", id, len(id), err, proposed)
			}
			if len(cfg.Issuers) != step.issuers {
				t.Errorf("the proposed file has %d issuers, want %d", len(cfg.Issuers), step.issuers)
			}
			// A console change may add or change no jwks_file.
			if names := identity.JWKSFileChanges(base, cfg); len(names) > 0 {
				t.Errorf("the proposed file adds or changes the jwks_file of %v", names)
			}
			if string(proposed) == install {
				t.Error("the proposed file is the install's: the proposal would change nothing")
			}
		})
	}
}

// labBetween is the text of src after the first start and before the next
// end.
func labBetween(t *testing.T, src, start, end string) string {
	t.Helper()
	_, after, ok := strings.Cut(src, start)
	if !ok {
		t.Fatalf("lab.sh has no %q", start)
	}
	in, _, ok := strings.Cut(after, end)
	if !ok {
		t.Fatalf("lab.sh has no %q after %q", end, start)
	}
	return in
}

// labProposalLines is the command in a step's body that writes the
// proposed file "$sd/identity-$id.yaml": a sed line, or a python3 -c
// program and the line that ends it.
func labProposalLines(t *testing.T, body string) string {
	t.Helper()
	lines := strings.Split(body, "\n")
	for i, l := range lines {
		if !strings.Contains(l, `>"$sd/identity-$id.yaml"`) {
			continue
		}
		for j := i; j >= 0; j-- {
			if strings.Contains(lines[j], "sed \"") || strings.Contains(lines[j], "python3 -c '") {
				return strings.Join(lines[j:i+1], "\n")
			}
		}
		break
	}
	t.Fatal(`found no command that writes "$sd/identity-$id.yaml"`)
	return ""
}
