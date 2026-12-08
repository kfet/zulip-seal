//go:build linux && (386 || amd64 || arm64 || loong64 || riscv64 || s390x)

package secmem

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

var errBoom = errors.New("boom")

func TestNewAndDestroy(t *testing.T) {
	b, err := New(64)
	if errors.Is(err, unix.ENOSYS) {
		t.Skip("kernel lacks memfd_secret")
	}
	if err != nil {
		t.Fatal(err)
	}
	copy(b.Bytes(), "secret")
	if string(b.Bytes()[:6]) != "secret" {
		t.Fatal("write")
	}
	b.Destroy()
	b.Destroy()
	if b.Bytes() != nil {
		t.Fatal("not released")
	}
}

func TestNewErrors(t *testing.T) {
	if _, err := New(0); err == nil {
		t.Fatal("size 0")
	}
	restore := func(f func()) { t.Cleanup(f) }

	oldSC := syscall3
	restore(func() { syscall3 = oldSC })
	syscall3 = func(uintptr, uintptr, uintptr, uintptr) (uintptr, uintptr, unix.Errno) {
		return 0, 0, unix.EPERM
	}
	if _, err := New(8); !errors.Is(err, unix.EPERM) {
		t.Fatal(err)
	}

	syscall3 = func(uintptr, uintptr, uintptr, uintptr) (uintptr, uintptr, unix.Errno) { return 99, 0, 0 }
	oldClose := closeFD
	restore(func() { closeFD = oldClose })
	closeFD = func(int) error { return nil }

	oldTr := ftruncate
	restore(func() { ftruncate = oldTr })
	ftruncate = func(int, int64) error { return errBoom }
	if _, err := New(8); !errors.Is(err, errBoom) {
		t.Fatal(err)
	}
	ftruncate = func(int, int64) error { return nil }

	oldMmap := mmap
	restore(func() { mmap = oldMmap })
	mmap = func(int, int64, int, int, int) ([]byte, error) { return nil, errBoom }
	if _, err := New(8); !errors.Is(err, errBoom) {
		t.Fatal(err)
	}
}

func TestHarden(t *testing.T) {
	oldP, oldR := prctl, setrlimit
	t.Cleanup(func() { prctl, setrlimit = oldP, oldR })

	prctl = func(int, uintptr, uintptr, uintptr, uintptr) error { return errBoom }
	if err := Harden(); !errors.Is(err, errBoom) {
		t.Fatal(err)
	}
	prctl = func(int, uintptr, uintptr, uintptr, uintptr) error { return nil }
	setrlimit = func(int, *unix.Rlimit) error { return errBoom }
	if err := Harden(); !errors.Is(err, errBoom) {
		t.Fatal(err)
	}
	setrlimit = func(int, *unix.Rlimit) error { return nil }
	if err := Harden(); err != nil {
		t.Fatal(err)
	}
}

func TestZero(t *testing.T) {
	b := []byte("abc")
	Zero(b)
	if string(b) != "\x00\x00\x00" {
		t.Fatal("zero")
	}
}

func TestProtect(t *testing.T) {
	old := setrlimit
	t.Cleanup(func() { setrlimit = old })
	setrlimit = func(int, *unix.Rlimit) error { return errBoom }
	if err := Protect(); !errors.Is(err, errBoom) {
		t.Fatal(err)
	}
	setrlimit = func(int, *unix.Rlimit) error { return nil }
	if err := Protect(); err != nil {
		t.Fatal(err)
	}
}
