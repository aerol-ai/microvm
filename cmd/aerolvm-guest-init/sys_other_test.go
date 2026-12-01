//go:build !linux

package main

import (
	"errors"
	"testing"
)

func TestOtherSystem(t *testing.T) {
	s := newSystem()
	if err := run(s, 1); !errors.Is(err, errNotInit) {
		t.Fatalf("run = %v, want errNotInit", err)
	}
	if err := s.mount(); !errors.Is(err, errLinuxOnly) {
		t.Errorf("mount = %v", err)
	}
	if _, err := s.dial(); !errors.Is(err, errLinuxOnly) {
		t.Errorf("dial = %v", err)
	}
	if _, err := s.nsm(nil); !errors.Is(err, errLinuxOnly) {
		t.Errorf("nsm = %v", err)
	}
	if err := s.powerOff(); !errors.Is(err, errLinuxOnly) {
		t.Errorf("powerOff = %v", err)
	}
	s.sleep(0)
	if s.release() != "" || s.console() == nil {
		t.Error("release or console")
	}
}
