// Package secmem holds key material in memory that the kernel keeps away from
// other processes, swap and core dumps.
//
// On Linux a Buffer lives in memfd_secret(2) pages: they are not in the
// kernel direct map, cannot be swapped and are not readable via
// /proc/<pid>/mem. The process also turns off core dumps and ptrace
// attachment with Harden.
package secmem

import "errors"

// ErrUnsupported means this platform has no secret memory.
var ErrUnsupported = errors.New("secmem: secret memory is not supported on this platform")

// Buffer is a fixed-size region of secret memory.
type Buffer struct {
	b    []byte
	free func([]byte)
}

// Bytes returns the buffer contents. The slice is invalid after Destroy.
func (s *Buffer) Bytes() []byte { return s.b }

// Destroy zeroes and releases the buffer. It is safe to call twice.
func (s *Buffer) Destroy() {
	if s.b == nil {
		return
	}
	clear(s.b)
	s.free(s.b)
	s.b = nil
}

// Zero overwrites b with zeros.
func Zero(b []byte) { clear(b) }
