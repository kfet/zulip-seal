//go:build !darwin && !(linux && (386 || amd64 || arm64 || loong64 || riscv64 || s390x))

package secmem

// New fails: only Linux has memfd_secret, and x/sys names the syscall
// only on some architectures.
func New(n int) (*Buffer, error) { return nil, ErrUnsupported }

// Harden fails: the Linux process controls it uses do not exist here.
func Harden() error { return ErrUnsupported }

// Protect fails: the process controls it uses do not exist here.
func Protect() error { return ErrUnsupported }
