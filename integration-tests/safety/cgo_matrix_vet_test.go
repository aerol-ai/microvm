package safety

import (
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestCgoMatrixVetsThe32BitTargets: #1812 found 32-bit breaks that no job
// saw, because the only 32-bit check, test.yml's sandboxd-cgo-matrix,
// built sandboxd alone: untyped constants past a 32-bit int in three test
// files, a syscall linux/386 lacks in the guest init, and an ioctl number
// past a 32-bit int there on arm. Its linux_386 and linux_armv7 legs now
// also run go vet ./... with the leg's own toolchain, after the sandboxd
// build, so it reuses that build's cache. Both legs: the two build
// different files (sys_linux.go is linux && !386).
func TestCgoMatrixVetsThe32BitTargets(t *testing.T) {
	var wf struct {
		Jobs map[string]struct {
			Strategy struct {
				Matrix struct {
					Include []map[string]string `yaml:"include"`
				} `yaml:"matrix"`
			} `yaml:"strategy"`
			Steps []kindStep `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(readRepoFile(t, ".github", "workflows", "test.yml")), &wf); err != nil {
		t.Fatalf("parse test.yml: %v", err)
	}
	job, ok := wf.Jobs["sandboxd-cgo-matrix"]
	if !ok {
		t.Fatal("test.yml has no sandboxd-cgo-matrix job")
	}
	for suffix, goarch := range map[string]string{"linux_386": "386", "linux_armv7": "arm"} {
		if !slices.ContainsFunc(job.Strategy.Matrix.Include, func(leg map[string]string) bool {
			return leg["suffix"] == suffix && leg["goos"] == "linux" && leg["goarch"] == goarch
		}) {
			t.Errorf("sandboxd-cgo-matrix has no %s leg (linux/%s)", suffix, goarch)
		}
	}

	build := slices.IndexFunc(job.Steps, func(s kindStep) bool {
		return strings.Contains(s.Run, "go build") && strings.Contains(s.Run, "./cmd/sandboxd")
	})
	vet := slices.IndexFunc(job.Steps, func(s kindStep) bool { return strings.TrimSpace(s.Run) == "go vet ./..." })
	if vet < 0 {
		t.Fatal("sandboxd-cgo-matrix runs no `go vet ./...`: a 32-bit break in a test file or another command shows only at release time, or never")
	}
	if build < 0 || vet < build {
		t.Errorf("the vet is step %d, the sandboxd build step %d: vet after the build, so it reuses the build's cache", vet, build)
	}
	s := job.Steps[vet]
	for _, suffix := range []string{"linux_386", "linux_armv7"} {
		if !strings.Contains(s.If, "matrix.suffix == '"+suffix+"'") {
			t.Errorf("the vet step's if: %q leaves out the %s leg", s.If, suffix)
		}
	}
	want := map[string]string{
		"CGO_ENABLED": "1",
		"GOOS":        "${{ matrix.goos }}",
		"GOARCH":      "${{ matrix.goarch }}",
		"GOARM":       "${{ matrix.goarm }}",
		"CC":          "${{ matrix.cc }}",
	}
	for k, v := range want {
		if got := envString(s, k); got != v {
			t.Errorf("the vet step's %s = %q, want %q: it must vet with the leg's own target and C compiler", k, got, v)
		}
	}
	if s.ContinueOnError != nil && s.ContinueOnError != false {
		t.Errorf("the vet step has continue-on-error %v: a 32-bit break would not fail the leg", s.ContinueOnError)
	}
}
