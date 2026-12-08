//go:build linux && (386 || amd64 || arm64 || loong64 || riscv64 || s390x)

package secmem

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// Syscall seams, replaced in tests to reach the error paths.
var (
	syscall3  = unix.Syscall
	ftruncate = unix.Ftruncate
	mmap      = unix.Mmap
	munmap    = unix.Munmap
	closeFD   = unix.Close
	prctl     = unix.Prctl
	setrlimit = unix.Setrlimit
)

func memfdSecret() (int, error) {
	fd, _, errno := syscall3(unix.SYS_MEMFD_SECRET, uintptr(unix.O_CLOEXEC), 0, 0)
	if errno != 0 {
		return -1, errno
	}
	return int(fd), nil
}

// New returns a Buffer of n bytes in memfd_secret memory, which the kernel
// keeps locked.
func New(n int) (*Buffer, error) {
	if n <= 0 {
		return nil, fmt.Errorf("secmem: bad size %d", n)
	}
	fd, err := memfdSecret()
	if err != nil {
		return nil, fmt.Errorf("secmem: memfd_secret: %w", err)
	}
	// The mapping keeps the pages alive after the descriptor closes.
	defer closeFD(fd)
	if err := ftruncate(fd, int64(n)); err != nil {
		return nil, fmt.Errorf("secmem: ftruncate: %w", err)
	}
	b, err := mmap(fd, 0, n, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return nil, fmt.Errorf("secmem: mmap: %w", err)
	}
	// No mlock call: the kernel maps secretmem with VM_LOCKED already (it
	// counts against RLIMIT_MEMLOCK), and mlock on it fails with ENOMEM.
	return &Buffer{b: b, free: func(b []byte) { _ = munmap(b) }}, nil
}

// Harden makes the process non-dumpable (no core dumps, no ptrace by
// same-uid processes, /proc/<pid>/mem closed) and sets the core size limit to
// zero.
func Harden() error {
	if err := prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("secmem: PR_SET_DUMPABLE: %w", err)
	}
	if err := setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		return fmt.Errorf("secmem: RLIMIT_CORE: %w", err)
	}
	return nil
}

// Protect sets the core size limit to zero. Unlike Harden it keeps the
// process dumpable, so same-user tools can still read /proc/<pid>/exe;
// a Buffer is in memfd_secret pages, which /proc/<pid>/mem cannot read.
func Protect() error {
	if err := setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		return fmt.Errorf("secmem: RLIMIT_CORE: %w", err)
	}
	return nil
}
