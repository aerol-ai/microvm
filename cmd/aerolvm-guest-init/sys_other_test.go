//go:build !linux || 386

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
	if _, err := s.sysctl("kernel/hotplug", "\n"); !errors.Is(err, errLinuxOnly) {
		t.Errorf("sysctl = %v", err)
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
	if _, err := s.links(); !errors.Is(err, errLinuxOnly) {
		t.Errorf("links = %v", err)
	}
	if _, err := s.netlink(nil); !errors.Is(err, errLinuxOnly) {
		t.Errorf("netlink = %v", err)
	}
	for name, err := range map[string]error{
		"mountRoot":  s.mountRoot("vda"),
		"mkfs":       s.mkfs("dm-0"),
		"openDrive":  second(s.openDrive("vdb")),
		"sectors":    second(s.diskSectors("vda")),
		"cryptDisk":  second(s.cryptDisk("vda", 8, nil)),
		"switchRoot": s.switchRoot(),
		"resolver":   s.resolver(""),
		"exec":       s.exec(nil, nil, nil, ""),
	} {
		if !errors.Is(err, errLinuxOnly) {
			t.Errorf("%s = %v", name, err)
		}
	}
}

func second[T any](_ T, err error) error { return err }
