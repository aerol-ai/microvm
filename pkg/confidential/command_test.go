package confidential

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// commandVectors are testdata/command_vectors.json: computed apart from
// this package and from the init, which checks the same file.
type commandVectors struct {
	Vectors []struct {
		Name        string   `json:"name"`
		Argv        []string `json:"argv"`
		Cmd         string   `json:"cmd"`
		EncodingHex string   `json:"encoding_hex"`
	} `json:"vectors"`
}

func TestCommandTextVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/command_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v commandVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Vectors) < 5 {
		t.Fatalf("%d vectors", len(v.Vectors))
	}
	seen := map[string]string{}
	for _, c := range v.Vectors {
		if got := CommandText(c.Argv); got != c.Cmd {
			t.Errorf("%s: CommandText(%q) = %s, want %s", c.Name, c.Argv, got, c.Cmd)
		}
		if c.EncodingHex != "" {
			if got := hex.EncodeToString(CommandEncoding(c.Argv)); got != c.EncodingHex {
				t.Errorf("%s: CommandEncoding = %s, want %s", c.Name, got, c.EncodingHex)
			}
		}
		if other, ok := seen[c.Cmd]; ok {
			t.Errorf("%s and %s share cmd=%s", c.Name, other, c.Cmd)
		}
		seen[c.Cmd] = c.Name
	}
	// nil and an empty list both run the image's own command.
	if CommandText(nil) != CommandImage || CommandText([]string{}) != CommandImage {
		t.Error("no command is not cmd=image")
	}
}

func TestImageText(t *testing.T) {
	d, a := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	want := "aerolvm-image/3 disk=guest-verified digest=" + d + " agent=" + a + " cmd=image env=none"
	if got := ImageText(d, a, CommandImage, EnvText("")); got != want {
		t.Fatalf("ImageText = %q", got)
	}
	m := Measures{Image: d, Agent: a, Command: []string{"sh"}, Profile: ProfileOpen, SandboxID: "sb", KMS: KMS{}}
	if got := m.Texts()[0]; got != ImageText(d, a, CommandText([]string{"sh"}), EnvNone) || !strings.Contains(got, " cmd=sha256:") || !strings.HasSuffix(got, " env=none") {
		t.Fatalf("PCR16 with a command = %q", got)
	}
	// A sealed env puts its box's digest in env=; none keeps the bytes
	// every guest measured before sealed env.
	e := "sha256:" + strings.Repeat("c", 64)
	m.Env = e
	if got := m.Texts()[0]; !strings.HasSuffix(got, " env="+e) || got == ImageText(d, a, CommandText([]string{"sh"}), EnvNone) {
		t.Fatalf("PCR16 with a sealed env = %q", got)
	}
	if EnvText(e) != e || EnvText("") != EnvNone {
		t.Fatal("EnvText")
	}
}
