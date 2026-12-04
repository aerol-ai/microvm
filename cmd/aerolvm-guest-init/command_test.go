package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The init's copy of the command encoding gives the vectors
// pkg/confidential's copy is checked against too (computed apart from
// both).
func TestCommandTextVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "pkg", "confidential", "testdata", "command_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Vectors []struct {
			Name        string   `json:"name"`
			Cmd         string   `json:"cmd"`
			EncodingHex string   `json:"encoding_hex"`
			Argv        []string `json:"argv"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &v); err != nil || len(v.Vectors) < 5 {
		t.Fatalf("vectors: %v (%d)", err, len(v.Vectors))
	}
	pinned := 0
	for _, c := range v.Vectors {
		if c.EncodingHex != "" {
			pinned++
		}
		if got := commandText(c.Argv); got != c.Cmd {
			t.Errorf("%s: commandText = %s, want %s", c.Name, got, c.Cmd)
		}
		if c.EncodingHex != "" && hex.EncodeToString(commandEncoding(c.Argv)) != c.EncodingHex {
			t.Errorf("%s: commandEncoding = %x", c.Name, commandEncoding(c.Argv))
		}
	}
	if pinned == 0 {
		t.Error("no vector pins the encoding's bytes")
	}
}

func TestCheckCommand(t *testing.T) {
	many := make([]string, maxCommandArgs+1)
	for i := range many {
		many[i] = "a"
	}
	for _, c := range []struct {
		argv []string
		bad  string
	}{
		{nil, ""},
		{[]string{"/bin/server", ""}, ""},
		{[]string{strings.Repeat("x", maxCommandBytes)}, ""},
		{[]string{strings.Repeat("x", maxCommandBytes), "y"}, "bytes, at most"},
		{many, "arguments, at most"},
		{[]string{""}, "the program's name is empty"},
		{[]string{"sh", "a\x00b"}, "argument 1 holds a NUL byte"},
	} {
		err := checkCommand(c.argv)
		if (c.bad == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.bad)) {
			t.Errorf("checkCommand(%d args) = %v, want %q", len(c.argv), err, c.bad)
		}
	}
}
