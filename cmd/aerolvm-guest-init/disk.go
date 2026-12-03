package main

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

// The sandbox's disk (plans/security-gaps-m1-m4.md §5.2 point 3): the host
// attaches an empty drive, and the guest makes it an encrypted one before
// anything is written to it. Plain dm-crypt, aes-xts-plain64 with a
// 512-bit key (AES-256 in XTS), set up by the init itself through the
// device mapper's ioctls: no cryptsetup and no LUKS header, since nothing
// but this boot ever needs the key. The key comes from the NSM's random
// source, goes to the kernel in the table and is wiped here; it never
// leaves the guest. So the host sees only ciphertext on the drive.
//
// What this does not give, in v1: integrity. XTS hides what the sandbox
// writes but does not detect a change: the host can corrupt a sector, or
// put back an old one. And a stopped or crashed VM's disk cannot be opened
// again until its key is wrapped by KMS (eng review D19).

const (
	// cryptName is the mapping's name; there is one per guest.
	cryptName = "aerolvm-disk"
	// cryptCipher and cryptKeyBytes: AES-256 in XTS mode takes two
	// 256-bit keys.
	cryptCipher   = "aes-xts-plain64"
	cryptKeyBytes = 64
	// maxRandomCalls bounds the NSM calls for one key; the NSM answers
	// 256 bytes a call.
	maxRandomCalls = 8
)

// getRandomRequest is the NSM's request for random bytes: the variant with
// no fields, as a CBOR text string.
func getRandomRequest() []byte {
	return cborText(nil, "GetRandom")
}

// diskKey asks the NSM for cryptKeyBytes random bytes.
func diskKey(nsm func([]byte) ([]byte, error)) ([]byte, error) {
	key := make([]byte, 0, cryptKeyBytes)
	for i := 0; len(key) < cryptKeyBytes; i++ {
		if i == maxRandomCalls {
			n := len(key)
			clear(key)
			return nil, fmt.Errorf("the NSM gave %d random bytes in %d calls, want %d", n, i, cryptKeyBytes)
		}
		raw, err := nsm(getRandomRequest())
		if err != nil {
			clear(key)
			return nil, fmt.Errorf("nsm: %w", err)
		}
		fields, err := nsmAnswer(raw, "GetRandom")
		// The answer holds the random bytes too (the NSM's buffer is wiped
		// by the call itself, sys_linux.go nsm).
		clear(raw)
		if err != nil {
			clear(key)
			return nil, err
		}
		random, _ := fields["random"].([]byte)
		key = append(key, random[:min(len(random), cryptKeyBytes-len(key))]...)
		clear(random)
	}
	return key, nil
}

// The device mapper's ioctl interface (include/uapi/linux/dm-ioctl.h).
const (
	dmVersionMajor = 4
	// dmIoctlSize is sizeof(struct dm_ioctl): 312 on every Linux ABI.
	dmIoctlSize = 312
	// dmTargetSize is sizeof(struct dm_target_spec).
	dmTargetSize = 40
	dmNameLen    = 128
	// dmSecureDataFlag (DM_SECURE_DATA_FLAG) has the kernel wipe its own
	// copy of the ioctl's buffer once the call is done: the table load's
	// buffer holds the key.
	dmSecureDataFlag = 1 << 15
	// The commands: _IOWR(0xfd, nr, struct dm_ioctl).
	dmDevCreate  = 0xC000FD03 | dmIoctlSize<<16
	dmDevRemove  = 0xC000FD04 | dmIoctlSize<<16
	dmDevSuspend = 0xC000FD06 | dmIoctlSize<<16
	dmTableLoad  = 0xC000FD09 | dmIoctlSize<<16
)

// dmBuffer is one device mapper ioctl's argument: struct dm_ioctl for the
// device name, then (for a table load) one struct dm_target_spec and its
// parameter string, each 8-byte aligned, as libdevmapper lays them out.
func dmBuffer(name string, target *dmTarget) ([]byte, error) {
	if name == "" || len(name) >= dmNameLen {
		return nil, fmt.Errorf("device mapper name %q", name)
	}
	size := dmIoctlSize
	var params []byte
	if target != nil {
		params = append(append([]byte(nil), target.params...), 0)
		size += dmTargetSize + len(params)
		size = (size + 7) &^ 7
	}
	b := make([]byte, size)
	ne := binary.NativeEndian
	ne.PutUint32(b[0:], dmVersionMajor) // version[0]
	ne.PutUint32(b[12:], uint32(size))  // data_size
	ne.PutUint32(b[16:], dmIoctlSize)   // data_start
	copy(b[48:48+dmNameLen], name)      // name (after dev at 40)
	if target != nil {
		ne.PutUint32(b[20:], 1)                // target_count
		ne.PutUint32(b[28:], dmSecureDataFlag) // flags
		t := b[dmIoctlSize:]
		ne.PutUint64(t[0:], 0)              // sector_start
		ne.PutUint64(t[8:], target.sectors) // length
		copy(t[24:24+16], target.kind)      // target_type (after status, next)
		copy(t[dmTargetSize:], params)
		clear(params)
	}
	return b, nil
}

// dmTarget is one table line. params is bytes, not a string, so the key
// in it can be wiped.
type dmTarget struct {
	sectors uint64
	kind    string
	params  []byte
}

// cryptTarget is the table line for device: the whole drive, encrypted
// with key. The line holds the key in hex: the caller wipes it after use.
func cryptTarget(device string, sectors uint64, key []byte) (*dmTarget, error) {
	if len(key) != cryptKeyBytes {
		return nil, fmt.Errorf("a %d-byte key, want %d", len(key), cryptKeyBytes)
	}
	if sectors == 0 {
		return nil, errors.New("the disk has no sectors")
	}
	params := make([]byte, 0, len(cryptCipher)+2*len(key)+len(device)+16)
	params = append(params, cryptCipher+" "...)
	params = hex.AppendEncode(params, key)
	params = append(params, " 0 /dev/"+device+" 0"...)
	return &dmTarget{sectors: sectors, kind: "crypt", params: params}, nil
}

// dmDevice reads the device number the kernel gave a new mapping (dev, at
// offset 40) and returns its node's name under /dev: devtmpfs names a
// mapping dm-<minor>.
func dmDevice(b []byte) (string, error) {
	if len(b) < dmIoctlSize {
		return "", errors.New("short device mapper answer")
	}
	dev := binary.NativeEndian.Uint64(b[40:])
	// The kernel's huge_encode_dev: the minor is the low 8 bits and bits
	// 20 and up.
	minor := (dev & 0xff) | ((dev >> 12) & 0xfffff00)
	return fmt.Sprintf("dm-%d", minor), nil
}
