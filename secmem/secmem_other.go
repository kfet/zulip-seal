//go:build !linux

package secmem

// New fails: only Linux has memfd_secret.
func New(n int) (*Buffer, error) { return nil, ErrUnsupported }

// Harden fails: the Linux process controls it uses do not exist here.
func Harden() error { return ErrUnsupported }
