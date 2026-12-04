//go:build linux

package nsm

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ioctlRaw is _IOWR(0x0A, 0, struct nsm_raw): read and write (3) << 30 |
// sizeof(struct nsm_raw) (32) << 16 | 0x0A << 8, as the init sends it.
const ioctlRaw = 0xC0200A00

type iovec struct {
	addr uint64
	len  uint64
}

type raw struct {
	request  iovec
	response iovec
}

// One call at a time: the buffers are shared, and the NSM serves one
// request per open file anyway.
var (
	mu      sync.Mutex
	reqBuf  [maxRequest]byte
	respBuf [maxResponse]byte
	args    raw
)

// device opens the NSM; a test points it elsewhere.
var device = func() (*os.File, error) { return os.OpenFile(Device, os.O_RDWR, 0) }

// ioctl is the system call; a test fakes it.
var ioctl = func(fd uintptr, req uintptr, arg unsafe.Pointer) error {
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, fd, req, uintptr(arg)); errno != 0 {
		return errno
	}
	return nil
}

func call(req []byte) ([]byte, error) {
	if len(req) > maxRequest {
		return nil, fmt.Errorf("nsm: a request of %d bytes is over the NSM's %d", len(req), maxRequest)
	}
	f, err := device()
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrUnavailable
	}
	if err != nil {
		return nil, fmt.Errorf("nsm: %w", err)
	}
	defer f.Close()
	mu.Lock()
	defer mu.Unlock()
	defer clear(respBuf[:])
	defer clear(reqBuf[:])
	n := copy(reqBuf[:], req)
	args = raw{
		request:  iovec{addr: uint64(uintptr(unsafe.Pointer(&reqBuf[0]))), len: uint64(n)},
		response: iovec{addr: uint64(uintptr(unsafe.Pointer(&respBuf[0]))), len: maxResponse},
	}
	if err := ioctl(f.Fd(), ioctlRaw, unsafe.Pointer(&args)); err != nil {
		return nil, fmt.Errorf("nsm: ioctl: %w", err)
	}
	if args.response.len > maxResponse {
		return nil, fmt.Errorf("nsm: an answer of %d bytes, over the NSM's %d", args.response.len, maxResponse)
	}
	return append([]byte(nil), respBuf[:args.response.len]...), nil
}
