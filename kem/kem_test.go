package kem

import (
	"bytes"
	"crypto/ecdh"
	"errors"
	"testing"

	"crypto/mlkem"

	"github.com/kfet/zulip-seal/device"
)

func dev(t *testing.T) *device.File {
	t.Helper()
	var b bytes.Buffer
	if err := device.GenerateFile(&b, nil); err != nil {
		t.Fatal(err)
	}
	f, err := device.OpenFile(b.Bytes(), device.HeapAlloc)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// broken fails one of the two device operations.
type broken struct {
	*device.File
	ecdhErr, kemErr error
}

func (b broken) ECDH(p *ecdh.PublicKey) ([]byte, error) {
	if b.ecdhErr != nil {
		return nil, b.ecdhErr
	}
	return b.File.ECDH(p)
}

func (b broken) Decapsulate(ct []byte) ([]byte, error) {
	if b.kemErr != nil {
		return nil, b.kemErr
	}
	return b.File.Decapsulate(ct)
}

func TestWrapUnwrap(t *testing.T) {
	a, b, c := dev(t), dev(t), dev(t)
	secret := []byte("0123456789abcdef0123456789abcdef")
	w, err := Wrap([]device.Public{a.Public(), b.Public()}, []byte("info"), secret)
	if err != nil {
		t.Fatal(err)
	}
	if len(w) != 1+2*(StanzaOverhead+len(secret)) {
		t.Fatal(len(w))
	}
	for _, d := range []*device.File{a, b} {
		got, err := Unwrap(d, []byte("info"), w)
		if err != nil || !bytes.Equal(got, secret) {
			t.Fatal(err)
		}
	}
	if _, err := Unwrap(c, []byte("info"), w); !errors.Is(err, ErrNotForUs) {
		t.Fatal(err)
	}
	if _, err := Unwrap(a, []byte("other"), w); !errors.Is(err, ErrAuth) {
		t.Fatal(err)
	}
	// Each half of the hybrid is needed: replacing either ciphertext
	// breaks the wrap.
	for _, off := range []int{1 + device.IDSize + 1, 1 + device.IDSize + device.P256PointSize + 5} {
		bad := bytes.Clone(w)
		bad[off] ^= 1
		if _, err := Unwrap(a, []byte("info"), bad); err == nil {
			t.Fatalf("tampered at %d opened", off)
		}
	}
}

func TestWrapErrors(t *testing.T) {
	a := dev(t)
	if _, err := Wrap(nil, nil, []byte("x")); err == nil {
		t.Fatal("no recipients")
	}
	many := make([]device.Public, 256)
	for i := range many {
		many[i] = a.Public()
	}
	if _, err := Wrap(many, nil, []byte("x")); err == nil {
		t.Fatal("too many")
	}
	if _, err := Wrap([]device.Public{a.Public()}, nil, make([]byte, MaxSecret+1)); err == nil {
		t.Fatal("big secret")
	}
}

func TestUnwrapErrors(t *testing.T) {
	a := dev(t)
	w, _ := Wrap([]device.Public{a.Public()}, nil, []byte("s"))
	for _, bad := range [][]byte{nil, {0}, append([]byte{2}, w[1:]...), append([]byte{3}, w[1:]...), {1, 2, 3}} {
		if _, err := Unwrap(a, nil, bad); !errors.Is(err, ErrMalformed) {
			t.Errorf("%v", err)
		}
	}
	// A bad ephemeral point.
	bp := bytes.Clone(w)
	bp[1+device.IDSize] = 9
	if _, err := Unwrap(a, nil, bp); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
	boom := errors.New("chip")
	if _, err := Unwrap(broken{File: a, ecdhErr: boom}, nil, w); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if _, err := Unwrap(broken{File: a, kemErr: boom}, nil, w); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	_ = mlkem.CiphertextSize768
}
