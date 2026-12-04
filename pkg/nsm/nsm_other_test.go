//go:build !linux

package nsm

import (
	"errors"
	"testing"
)

func TestNoNSMOffLinux(t *testing.T) {
	if _, err := Attest([]byte{1}, nil); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Attest = %v", err)
	}
}
