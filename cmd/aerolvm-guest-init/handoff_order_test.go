package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// The kernel is locked first: before the init dials the host, so before
// BOOT measures anything and before any KMS call. Each sysctl must exist,
// take its value and read it back; any failure ends the boot there,
// before any dial or NSM call.
func TestLockKernel(t *testing.T) {
	failOn := func(name string, err error) func(string, string) (string, error) {
		return func(n, value string) (string, error) {
			if n == name {
				return "", err
			}
			return value, nil
		}
	}
	readsBack := func(name, got string) func(string, string) (string, error) {
		return func(n, value string) (string, error) {
			if n == name {
				return got, nil
			}
			return value, nil
		}
	}
	without := func(name string) map[string]string {
		m := guestKernelSysctls()
		delete(m, name)
		return m
	}
	for _, c := range []struct {
		name    string
		sysctls map[string]string
		fn      func(name, value string) (string, error)
		err     string
	}{
		{name: "all four set"},
		{name: "a kernel without the uevent helper", sysctls: without("kernel/hotplug"), err: "set kernel/hotplug: file does not exist"},
		{name: "a kernel without modules", sysctls: without("kernel/modprobe"), err: "set kernel/modprobe: file does not exist"},
		{name: "a kernel without modules_disabled", sysctls: without("kernel/modules_disabled"), err: "set kernel/modules_disabled: file does not exist"},
		{name: "a kernel without kexec", sysctls: without("kernel/kexec_load_disabled"), err: "set kernel/kexec_load_disabled: file does not exist"},
		{name: "a kernel without any", sysctls: map[string]string{}, err: "set kernel/hotplug: file does not exist"},
		{name: "the uevent helper cannot be written", fn: failOn("kernel/hotplug", syscall.EACCES), err: "set kernel/hotplug: permission denied"},
		{name: "modprobe cannot be written", fn: failOn("kernel/modprobe", syscall.EROFS), err: "set kernel/modprobe: read-only file system"},
		{name: "modules_disabled cannot be written", fn: failOn("kernel/modules_disabled", syscall.EPERM), err: "set kernel/modules_disabled: operation not permitted"},
		{name: "kexec_load_disabled cannot be written", fn: failOn("kernel/kexec_load_disabled", syscall.EINVAL), err: "set kernel/kexec_load_disabled: invalid argument"},
		{name: "the uevent helper reads back set", fn: readsBack("kernel/hotplug", "/sbin/hotplug\n"),
			err: `kernel/hotplug is "/sbin/hotplug\n" after it was set to "\n"`},
		{name: "modprobe reads back set", fn: readsBack("kernel/modprobe", "/x"), err: `kernel/modprobe is "/x" after it was set to "\n"`},
		{name: "modules read back on", fn: readsBack("kernel/modules_disabled", "0\n"),
			err: `kernel/modules_disabled is "0\n" after it was set to "1\n"`},
		{name: "kexec reads back on", fn: readsBack("kernel/kexec_load_disabled", "0\n"),
			err: `kernel/kexec_load_disabled is "0\n" after it was set to "1\n"`},
		{name: "kexec reads back empty", fn: readsBack("kernel/kexec_load_disabled", ""),
			err: `kernel/kexec_load_disabled is "" after it was set to "1\n"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeSystem{pidVal: 1, sysctls: c.sysctls, sysctlFn: c.fn, dials: []error{nil}, host: "ATTEST 01\n"}
			err := run(f, 1)
			if c.err != "" {
				if err == nil || err.Error() != "lock the kernel: "+c.err {
					t.Fatalf("run = %v, want lock the kernel: %s", err, c.err)
				}
				if len(f.conns) != 0 || len(f.nsmLog) != 0 {
					t.Fatalf("after a lock failed: %d connections, NSM calls %v", len(f.conns), f.nsmLog)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := map[string]string{"kernel/hotplug": "\n", "kernel/modprobe": "\n", "kernel/modules_disabled": "1\n", "kernel/kexec_load_disabled": "1\n"}
			if !reflect.DeepEqual(f.sysctls, want) {
				t.Errorf("sysctls = %q, want %q", f.sysctls, want)
			}
			if got := strings.Join(f.handoff[:4], ", "); got != lockSteps {
				t.Fatalf("first steps: %s", got)
			}
			if len(f.conns) != 1 {
				t.Fatalf("%d connections after the kernel was locked, want 1", len(f.conns))
			}
		})
	}
}

// lockSteps are lockKernel's steps, in order, as the fake system logs them.
const lockSteps = "set kernel/hotplug, set kernel/modprobe, set kernel/modules_disabled, set kernel/kexec_load_disabled"

// The whole boot through run, in the order that keeps KMS from the
// sandbox's code: the helpers emptied first, BOOT's extend, then (DONE)
// the hand-off, the root switch and the agent, nothing in between.
func TestRunOrder(t *testing.T) {
	f := bootSystem(t)
	f.pidVal, f.dials, f.host = 1, []error{nil}, "BOOT "+bootArg(t, goodConfig())+"\nATTEST 01\nDISK\nDONE\n"
	if err := run(f, 1); err == nil || !strings.Contains(err.Error(), "fake exec returned") {
		t.Fatalf("run = %v, want the start's exec", err)
	}
	want := lockSteps + ", extend " + handoffBoot + ", document with PCR20 boot, extend " + handoffRun +
		", lock, switch root, exec"
	if got := strings.Join(f.handoff, ", "); got != want {
		t.Fatalf("steps:\n got %s\nwant %s", got, want)
	}
	if f.sysctls["kernel/hotplug"] != "\n" || f.sysctls["kernel/modprobe"] != "\n" ||
		f.sysctls["kernel/modules_disabled"] != "1\n" || f.sysctls["kernel/kexec_load_disabled"] != "1\n" {
		t.Fatalf("the kernel after the boot: %q", f.sysctls)
	}
}

// keyNumbers walks v as wipeNumbers does, reading only, and counts the
// slices of unsigned integers it reaches, those reached through an
// unexported field, and the non-zero values in them, to each slice's
// capacity.
func keyNumbers(v reflect.Value, hidden bool, seen map[uintptr]bool) (reached, hiddenSlices, nonZero int) {
	add := func(s, h, n int) { reached, hiddenSlices, nonZero = reached+s, hiddenSlices+h, nonZero+n }
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() || seen[v.Pointer()] {
			return
		}
		seen[v.Pointer()] = true
		return keyNumbers(v.Elem(), hidden, seen)
	case reflect.Struct:
		for i := range v.NumField() {
			add(keyNumbers(v.Field(i), hidden || !v.Type().Field(i).IsExported(), seen))
		}
	case reflect.Slice:
		switch v.Type().Elem().Kind() {
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
			full := v.Slice(0, v.Cap())
			n := 0
			for i := range full.Len() {
				if full.Index(i).Uint() != 0 {
					n++
				}
			}
			h := 0
			if hidden {
				h = 1
			}
			add(1, h, n)
			return
		}
		for i := range v.Len() {
			add(keyNumbers(v.Index(i), hidden, seen))
		}
	case reflect.Array:
		for i := range v.Len() {
			add(keyNumbers(v.Index(i), hidden, seen))
		}
	}
	return
}

func checkWiped(t *testing.T, key *rsa.PrivateKey) {
	t.Helper()
	reached, hidden, nonZero := keyNumbers(reflect.ValueOf(key), false, map[uintptr]bool{})
	// D, P, Q, Dp, Dq, Qinv and N in the fields; crypto/rsa's own copy
	// holds d, p, q, dP, dQ, qInv and the moduli in fields of its own.
	if reached < 14 || hidden < 7 {
		t.Fatalf("reached %d number slices, %d of them in crypto/rsa's own copy: the walk missed part of the key", reached, hidden)
	}
	if nonZero != 0 {
		t.Fatalf("%d non-zero words left in the key", nonZero)
	}
	for _, n := range [][]big.Word{key.D.Bits(), key.Primes[0].Bits(), key.Primes[1].Bits(), key.Precomputed.Dp.Bits()} {
		if len(n) == 0 || slices.ContainsFunc(n, func(w big.Word) bool { return w != 0 }) {
			t.Fatalf("a secret number is %v after the wipe", n)
		}
	}
}

// wipeKey zeroes the guest's key: its fields and crypto/rsa's own copy
// inside it. A key that was used (a decryption, as DISK's) is wiped the
// same way; a nil key is nothing to wipe.
func TestWipeKey(t *testing.T) {
	key, _, err := newReleaseKey()
	if err != nil {
		t.Fatal(err)
	}
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &key.PublicKey, []byte("k"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rsa.DecryptOAEP(sha256.New(), nil, key, ct, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, nonZero := keyNumbers(reflect.ValueOf(key), false, map[uintptr]bool{}); nonZero == 0 {
		t.Fatal("the walk reads a fresh key as zero: it checks nothing")
	}
	wipeKey(key)
	checkWiped(t, key)
	if _, err := rsa.DecryptOAEP(sha256.New(), nil, key, ct, nil); err == nil {
		t.Fatal("the wiped key still decrypts")
	}
	wipeKey(nil)
}

// wipeNumbers reaches numbers wherever a key type may keep them: behind
// a pointer met twice (and a cycle), in an array, in a slice of
// structs, in unexported fields; a nil pointer is skipped. Other values,
// a string or a signed number, stay as they are.
func TestWipeNumbersShapes(t *testing.T) {
	type node struct {
		words  []uint64
		next   *node
		hidden [2][]byte
		empty  *node
		name   string
		signed []int
	}
	shared := &node{words: []uint64{1, 2}, name: "n", signed: []int{-1}}
	shared.next = shared
	tail := make([]uint32, 1, 4)
	tail = append(tail, 5)[:1]
	v := struct {
		A, B  *node
		List  []node
		inner [1]struct{ n []uint32 }
	}{A: shared, B: shared, List: []node{{hidden: [2][]byte{{7}, {8, 9}}}}}
	v.inner[0].n = tail
	wipeNumbers(reflect.ValueOf(&v), map[uintptr]bool{})
	if _, _, nonZero := keyNumbers(reflect.ValueOf(&v), false, map[uintptr]bool{}); nonZero != 0 {
		t.Fatalf("%d non-zero words left", nonZero)
	}
	if tail[:2][1] != 0 {
		t.Fatal("the words past a slice's length, to its capacity, were left")
	}
	if shared.name != "n" || shared.signed[0] != -1 {
		t.Fatalf("a value that is not an unsigned number changed: %+v", shared)
	}
}

// DISK wipes the guest's key and drops it, whether it built the disk or
// failed: the key opens nothing after DISK, and it is gone long before
// the root switch. Its public half goes too: a later ATTEST names no key.
func TestDiskWipesTheKey(t *testing.T) {
	k := newTestEnvKey(t)
	box := k.sealFor(t, map[string]string{"K": "v"}, nil)
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("failed=%v", fail), func(t *testing.T) {
			f, cfg, b, sealed, _ := sealedEnvGuest(t, k, box, "")
			key, pub := b.key, b.pub
			if key == nil {
				t.Fatal("BOOT made no key")
			}
			g := &guest{sys: f, measured: true, measuring: true, measure: b, cfg: cfg}
			arg := base64.StdEncoding.EncodeToString(sealed)
			if fail {
				arg = base64.StdEncoding.EncodeToString([]byte("AB01 not for this guest"))
			}
			got := g.answer("DISK " + arg)
			if fail != strings.HasPrefix(got, "ERR ") {
				t.Fatalf("DISK = %q", got)
			}
			if g.agent != nil {
				_ = g.agent.Close()
			}
			if g.measure.key != nil || g.measure.pub != nil {
				t.Fatalf("after DISK: key kept %v, public half kept %v", g.measure.key != nil, g.measure.pub != nil)
			}
			checkWiped(t, key)
			// An ATTEST after DISK makes a document that names no key, so
			// no server or KMS seals anything to the wiped one.
			f.nsmPub = nil
			if got := g.answer("ATTEST 01"); !strings.HasPrefix(got, "DOC ") {
				t.Fatalf("ATTEST after DISK = %q", got)
			}
			if last := f.nsmLog[len(f.nsmLog)-1]; last != "Attestation" || f.nsmPub != nil || len(pub) == 0 {
				t.Fatalf("after DISK the NSM was asked %s with key %x", last, f.nsmPub)
			}
		})
	}
}

// The test fake's helpers are the guest kernel's (CONFIG_UEVENT_HELPER_PATH
// /sbin/hotplug, and modprobe), and its missing sysctl is the real one's
// error.
func TestFakeHelpers(t *testing.T) {
	f := &fakeSystem{}
	if got, err := f.sysctl("kernel/hotplug", "\n"); err != nil || got != "\n" {
		t.Fatalf("sysctl = %q, %v", got, err)
	}
	if _, err := f.sysctl("kernel/other", "\n"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a sysctl the kernel lacks = %v", err)
	}
}
