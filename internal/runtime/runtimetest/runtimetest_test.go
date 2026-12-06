package runtimetest

import (
	"testing"

	"github.com/aerol-ai/microvm/internal/runtime"
)

func TestConfidentialFirecrackerIsConfidential(t *testing.T) {
	if !runtime.IsConfidential(ConfidentialFirecracker{}) {
		t.Fatal("runtime.IsConfidential(ConfidentialFirecracker{}) = false")
	}
}
