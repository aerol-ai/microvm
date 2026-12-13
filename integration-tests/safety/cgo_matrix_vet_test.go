package safety

import (
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The vet step of test.yml's sandboxd-cgo-matrix job, and its if:.
const (
	cgoMatrixVet   = "go vet -trimpath ./..."
	cgoMatrixVetIf = "matrix.suffix == 'linux_386' || matrix.suffix == 'linux_armv7'"
)

// TestCgoMatrixVetsThe32BitTargets: #1812 found 32-bit breaks that no job
// saw, because the only 32-bit check, test.yml's sandboxd-cgo-matrix,
// built sandboxd alone: untyped constants past a 32-bit int in three test
// files, a syscall linux/386 lacks in the guest init, and an ioctl number
// past a 32-bit int there on arm. Its linux_386 and linux_armv7 legs now
// also vet every package with the leg's own toolchain. Both legs: the two
// build different files (sys_linux.go is linux && !386).
//
// The vet runs after the sandboxd build, with the build's -trimpath, so it
// reuses the packages the build compiled. -trimpath is part of each
// package's cache key: a plain go vet ./... after a -trimpath build
// compiled them all again, sqlite3's C code too.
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
	vet := slices.IndexFunc(job.Steps, func(s kindStep) bool { return strings.Contains(s.Run, "go vet") })
	if vet < 0 {
		t.Fatal("sandboxd-cgo-matrix runs no go vet: a 32-bit break in a test file or another command shows only at release time, or never")
	}
	s := job.Steps[vet]
	if got := strings.TrimSpace(s.Run); got != cgoMatrixVet {
		t.Errorf("the vet step runs %q, want %q: every package, with -trimpath like the sandboxd build, so it reuses what the build compiled", got, cgoMatrixVet)
	}
	if build < 0 || vet < build {
		t.Errorf("the vet is step %d, the sandboxd build step %d: vet after the build, so it reuses the build's cache", vet, build)
	} else if !strings.Contains(job.Steps[build].Run, "-trimpath") {
		t.Errorf("the sandboxd build runs %q, with no -trimpath: the vet's -trimpath then misses its cache; give both the same flags", job.Steps[build].Run)
	}
	if s.If != cgoMatrixVetIf {
		t.Errorf("the vet step's if: is %q, want %q: both 32-bit legs, and no other", s.If, cgoMatrixVetIf)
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
