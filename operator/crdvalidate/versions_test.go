package crdvalidate

import (
	"bufio"
	"os"
	"strings"
	"testing"
)

// This module validates the CRDs with the operator's Kubernetes libraries:
// every k8s.io/* and sigs.k8s.io/* module both go.mod files require is at
// the same version here as in the operator. Dependabot bumps the two
// folders in separate pull requests (.github/dependabot.yml), so this is
// what keeps them together: a bump of one fails here until the other
// lands with it.
func TestKubernetesVersionsMatchTheOperator(t *testing.T) {
	operator, own := requires(t, "../go.mod"), requires(t, "go.mod")
	shared := 0
	for m, v := range own {
		if !strings.HasPrefix(m, "k8s.io/") && !strings.HasPrefix(m, "sigs.k8s.io/") {
			continue
		}
		w, ok := operator[m]
		if !ok {
			continue
		}
		shared++
		if v != w {
			t.Errorf("%s is %s here and %s in the operator: move them together (in operator/crdvalidate: go get %s@%s, then go mod tidy)", m, v, w, m, w)
		}
	}
	if shared < 3 {
		t.Fatalf("only %d Kubernetes modules are in both go.mod files: the test no longer reads them", shared)
	}
}

// requires is each module a go.mod requires, with its version: the lines
// of its require blocks and single require lines.
func requires(t *testing.T, path string) map[string]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := map[string]string{}
	block := false
	s := bufio.NewScanner(f)
	for s.Scan() {
		line, _, _ := strings.Cut(s.Text(), "//")
		fields := strings.Fields(line)
		switch {
		case len(fields) == 2 && fields[0] == "require" && fields[1] == "(":
			block = true
		case block && len(fields) == 1 && fields[0] == ")":
			block = false
		case block && len(fields) == 2:
			out[fields[0]] = fields[1]
		case !block && len(fields) == 3 && fields[0] == "require":
			out[fields[1]] = fields[2]
		}
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		t.Fatalf("%s requires nothing", path)
	}
	return out
}
