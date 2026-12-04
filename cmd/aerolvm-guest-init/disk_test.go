package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

// The device mapper's ioctl argument, as include/uapi/linux/dm-ioctl.h
// lays it out: struct dm_ioctl (312 bytes: version[3] at 0, data_size at
// 12, data_start at 16, target_count at 20, dev at 40, name at 48), then
// struct dm_target_spec (sector_start at 0, length at 8, target_type at
// 24, 40 bytes) and its NUL-ended parameters, all 8-byte aligned.
func TestDMBuffer(t *testing.T) {
	ne := binary.NativeEndian
	b, err := dmBuffer("aerolvm-disk", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 312 || ne.Uint32(b[0:]) != 4 || ne.Uint32(b[12:]) != 312 || ne.Uint32(b[16:]) != 312 || ne.Uint32(b[20:]) != 0 ||
		ne.Uint32(b[28:]) != 0 {
		t.Fatalf("header % x", b[:32])
	}
	if got := string(bytes.TrimRight(b[48:48+128], "\x00")); got != "aerolvm-disk" {
		t.Fatalf("name %q", got)
	}
	key := bytes.Repeat([]byte{0xAB}, 64)
	target, err := cryptTarget("vda", 2097152, key)
	if err != nil {
		t.Fatal(err)
	}
	wantParams := "aes-xts-plain64 " + strings.Repeat("ab", 64) + " 0 /dev/vda 0"
	if string(target.params) != wantParams {
		t.Fatalf("params %q", target.params)
	}
	b, err = dmBuffer("aerolvm-disk", target)
	if err != nil {
		t.Fatal(err)
	}
	size := 312 + 40 + len(wantParams) + 1
	size = (size + 7) &^ 7
	if len(b) != size || ne.Uint32(b[12:]) != uint32(size) || ne.Uint32(b[20:]) != 1 {
		t.Fatalf("table buffer %d bytes (data_size %d, targets %d), want %d", len(b), ne.Uint32(b[12:]), ne.Uint32(b[20:]), size)
	}
	// DM_SECURE_DATA_FLAG (include/uapi/linux/dm-ioctl.h): the kernel wipes
	// its copy of the buffer that holds the key.
	if ne.Uint32(b[28:]) != 1<<15 {
		t.Fatalf("table load flags %#x, want DM_SECURE_DATA_FLAG", ne.Uint32(b[28:]))
	}
	spec := b[312:]
	if ne.Uint64(spec[0:]) != 0 || ne.Uint64(spec[8:]) != 2097152 || string(bytes.TrimRight(spec[24:40], "\x00")) != "crypt" {
		t.Fatalf("target spec % x", spec[:40])
	}
	if got := string(spec[40 : 40+len(wantParams)+1]); got != wantParams+"\x00" {
		t.Fatalf("params in the buffer %q", got)
	}
	// The command numbers: _IOWR(0xfd, nr, struct dm_ioctl).
	for name, got := range map[string]uint32{"create": dmDevCreate, "remove": dmDevRemove, "suspend": dmDevSuspend, "load": dmTableLoad} {
		if got>>16 != 0xC138 || got>>8&0xff != 0xfd {
			t.Errorf("%s = %#x", name, got)
		}
	}
	if dmDevCreate&0xff != 3 || dmDevRemove&0xff != 4 || dmDevSuspend&0xff != 6 || dmTableLoad&0xff != 9 {
		t.Error("command numbers")
	}
}

func TestDMBufferRefuses(t *testing.T) {
	for _, name := range []string{"", strings.Repeat("n", 128)} {
		if _, err := dmBuffer(name, nil); err == nil {
			t.Errorf("dmBuffer(%q) took it", name)
		}
	}
	if _, err := cryptTarget("vda", 8, make([]byte, 32)); err == nil || !strings.Contains(err.Error(), "a 32-byte key, want 64") {
		t.Errorf("short key = %v", err)
	}
	if _, err := cryptTarget("vda", 0, make([]byte, 64)); err == nil || !strings.Contains(err.Error(), "no sectors") {
		t.Errorf("no sectors = %v", err)
	}
}

// The kernel's huge_encode_dev: minor bits 0-7, major 8-19, minor 20-31.
func TestDMDevice(t *testing.T) {
	b := make([]byte, 312)
	for _, tc := range []struct {
		major, minor uint64
		want         string
	}{{253, 0, "dm-0"}, {253, 7, "dm-7"}, {253, 300, "dm-300"}} {
		dev := tc.minor&0xff | tc.major<<8 | (tc.minor&^0xff)<<12
		binary.NativeEndian.PutUint64(b[40:], dev)
		if got, err := dmDevice(b); err != nil || got != tc.want {
			t.Errorf("dev %d:%d = %q (%v), want %q", tc.major, tc.minor, got, err, tc.want)
		}
	}
	if _, err := dmDevice(b[:100]); err == nil {
		t.Error("a short answer took")
	}
}

// getRandomAnswer is the NSM's answer: {"GetRandom": {"random": b}}.
func getRandomAnswer(b []byte) []byte {
	r := cborText([]byte{0xA1}, "GetRandom")
	r = cborText(append(r, 0xA1), "random")
	return cborBytes(r, b)
}

func TestDiskKey(t *testing.T) {
	t.Run("one call of 256 bytes: the first 64", func(t *testing.T) {
		calls := 0
		var answer []byte
		key, err := diskKey(func(req []byte) ([]byte, error) {
			calls++
			if !bytes.Equal(req, []byte("\x69GetRandom")) {
				t.Fatalf("request % x", req)
			}
			b := make([]byte, 256)
			for i := range b {
				b[i] = byte(i)
			}
			answer = getRandomAnswer(b)
			return answer, nil
		})
		if err != nil || calls != 1 || len(key) != 64 || key[63] != 63 {
			t.Fatalf("key %x (%v), %d calls", key, err, calls)
		}
		// The NSM's answer held the key's bytes: it is wiped.
		if !bytes.Equal(answer, make([]byte, len(answer))) {
			t.Error("the NSM's answer still holds the random bytes")
		}
	})
	t.Run("short answers add up", func(t *testing.T) {
		calls := 0
		key, err := diskKey(func([]byte) ([]byte, error) {
			calls++
			return getRandomAnswer(bytes.Repeat([]byte{byte(calls)}, 30)), nil
		})
		if err != nil || calls != 3 || len(key) != 64 || key[0] != 1 || key[63] != 3 {
			t.Fatalf("key %x (%v), %d calls", key, err, calls)
		}
	})
	for _, tc := range []struct {
		name   string
		answer []byte
		err    error
		want   string
	}{
		{"the NSM fails", nil, errors.New("EIO"), "nsm: EIO"},
		{"the NSM answers an error", cborText([]byte{0xA1, 0x65, 'E', 'r', 'r', 'o', 'r'}, "InternalError"), nil, "the NSM answered error InternalError"},
		{"the NSM answers no bytes", getRandomAnswer(nil), nil, "the NSM gave 0 random bytes in 8 calls"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := diskKey(func([]byte) ([]byte, error) { return append([]byte(nil), tc.answer...), tc.err })
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("diskKey = %v, want %q", err, tc.want)
			}
		})
	}
}
