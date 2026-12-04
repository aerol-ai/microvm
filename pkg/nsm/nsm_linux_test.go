//go:build linux

package nsm

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

func TestAttestOnLinux(t *testing.T) {
	answer := []byte("the document")
	for _, tc := range []struct {
		name    string
		req     []byte
		openErr error
		ioErr   error
		respLen uint64
		wantErr string
		want    error
	}{
		{name: "a document", req: AttestationRequest([]byte{1, 2}, []byte{3}), respLen: uint64(len(answer))},
		{name: "no NSM", req: []byte{1}, openErr: os.ErrNotExist, want: ErrUnavailable},
		{name: "the device cannot open", req: []byte{1}, openErr: os.ErrPermission, wantErr: "permission"},
		{name: "the ioctl fails", req: []byte{1}, ioErr: syscall.EINVAL, wantErr: "ioctl: invalid argument"},
		{name: "an answer over the limit", req: []byte{1}, respLen: maxResponse + 1, wantErr: "over the NSM's"},
		{name: "a request over the limit", req: make([]byte, maxRequest+1), wantErr: "over the NSM's"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prevDev, prevIoctl := device, ioctl
			t.Cleanup(func() { device, ioctl = prevDev, prevIoctl })
			dev, err := os.Create(filepath.Join(t.TempDir(), "nsm"))
			if err != nil {
				t.Fatal(err)
			}
			device = func() (*os.File, error) {
				if tc.openErr != nil {
					return nil, tc.openErr
				}
				return dev, nil
			}
			ioctl = func(fd, req uintptr, arg unsafe.Pointer) error {
				if fd != dev.Fd() || req != ioctlRaw || arg != unsafe.Pointer(&args) {
					t.Errorf("ioctl(%d, %#x, %p)", fd, req, arg)
				}
				if got := string(reqBuf[:args.request.len]); got != string(tc.req) {
					t.Errorf("the NSM got % x, want % x", got, tc.req)
				}
				copy(respBuf[:], answer)
				args.response.len = tc.respLen
				return tc.ioErr
			}
			got, err := call(tc.req)
			switch {
			case tc.want != nil && !errors.Is(err, tc.want):
				t.Fatalf("call = %v, want %v", err, tc.want)
			case tc.want == nil && (err != nil) != (tc.wantErr != ""):
				t.Fatalf("call = %v, want %q", err, tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("call = %v, want %q", err, tc.wantErr)
			case tc.wantErr == "" && tc.want == nil && string(got) != string(answer):
				t.Fatalf("call = %q", got)
			}
			for _, b := range [][]byte{reqBuf[:], respBuf[:]} {
				for _, c := range b {
					if c != 0 {
						t.Fatal("the buffers still hold the call after it")
					}
				}
			}
		})
	}
}

// The real ioctl on a file that is not the NSM fails, and says so.
func TestRealIoctlRefusesAFile(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "not-nsm"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var a raw
	if err := ioctl(f.Fd(), ioctlRaw, unsafe.Pointer(&a)); err == nil {
		t.Fatal("an NSM ioctl on a plain file succeeded")
	}
}
