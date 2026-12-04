package confidential

import (
	"encoding/hex"
	"encoding/json"
	"errors"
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
	if got := ImageText(d, a, CommandImage); got != want {
		t.Fatalf("ImageText = %q", got)
	}
	m := Measures{Image: d, Agent: a, Command: []string{"sh"}, Profile: ProfileOpen, SandboxID: "sb", KMS: KMS{}}
	if got := m.Texts()[0]; got != ImageText(d, a, CommandText([]string{"sh"})) || !strings.Contains(got, " cmd=sha256:") {
		t.Fatalf("PCR16 with a command = %q", got)
	}
}

func TestCheckCommand(t *testing.T) {
	long := strings.Repeat("x", MaxCommandBytes)
	many := make([]string, MaxCommandArgs+1)
	for i := range many {
		many[i] = "a"
	}
	for _, c := range []struct {
		name string
		argv []string
		bad  string
	}{
		{"none", nil, ""},
		{"a server", []string{"/http-echo", "-listen=:8080"}, ""},
		{"empty argument after the program", []string{"x", ""}, ""},
		{"at the byte limit", []string{long}, ""},
		{"at the argument limit", many[:MaxCommandArgs], ""},
		{"over the byte limit", []string{long, "y"}, "bytes, at most"},
		{"over the argument limit", many, "arguments, at most"},
		{"empty program", []string{"", "x"}, "the program's name"},
		{"NUL", []string{"sh", "-c", "a\x00b"}, "argument 2 holds a NUL"},
	} {
		err := CheckCommand(c.argv)
		if c.bad == "" && err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if c.bad != "" && (!errors.Is(err, ErrInvalidCommand) || !strings.Contains(err.Error(), c.bad)) {
			t.Errorf("%s: %v, want %q", c.name, err, c.bad)
		}
	}
}
