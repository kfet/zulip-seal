//go:build darwin

package secmem

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// Syscall seams.
var (
	mmap       = unix.Mmap
	munmap     = unix.Munmap
	mlock      = unix.Mlock
	munlock    = unix.Munlock
	setrlimit  = unix.Setrlimit
	denyAttach = unix.PtraceDenyAttach
)

// New returns a Buffer of n bytes in anonymous memory locked with
// mlock(2), so it is never paged out. macOS has no memfd_secret: the
// pages stay readable by a debugger, which Harden and Protect forbid.
func New(n int) (*Buffer, error) {
	if n <= 0 {
		return nil, fmt.Errorf("secmem: bad size %d", n)
	}
	b, err := mmap(-1, 0, n, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		return nil, fmt.Errorf("secmem: mmap: %w", err)
	}
	if err := mlock(b); err != nil {
		_ = munmap(b)
		return nil, fmt.Errorf("secmem: mlock: %w", err)
	}
	return &Buffer{b: b, free: func(b []byte) { _ = munlock(b); _ = munmap(b) }}, nil
}

// Protect sets the core size limit to zero and denies debugger
// attachment (PT_DENY_ATTACH).
func Protect() error {
	if err := setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		return fmt.Errorf("secmem: RLIMIT_CORE: %w", err)
	}
	if err := denyAttach(); err != nil {
		return fmt.Errorf("secmem: PT_DENY_ATTACH: %w", err)
	}
	return nil
}

// Harden is Protect on macOS.
func Harden() error { return Protect() }
