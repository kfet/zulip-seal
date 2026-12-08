package device

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, errors.New("w") }

func open(t *testing.T) *File {
	t.Helper()
	var b bytes.Buffer
	if err := GenerateFile(&b, nil); err != nil {
		t.Fatal(err)
	}
	f, err := OpenFile(b.Bytes(), HeapAlloc)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestFileRoundTrip(t *testing.T) {
	a, b := open(t), open(t)
	defer a.Close()
	if a.Hardware() {
		t.Fatal("file is hardware")
	}
	s1, err := a.ECDH(b.Public().EC)
	if err != nil {
		t.Fatal(err)
	}
	s2, _ := b.ECDH(a.Public().EC)
	if !bytes.Equal(s1, s2) {
		t.Fatal("ecdh")
	}
	ss, ct := a.Public().KEM.Encapsulate()
	got, err := a.Decapsulate(ct)
	if err != nil || !bytes.Equal(got, ss) {
		t.Fatal("kem")
	}
	p, err := ParsePublic(" " + a.Public().String() + "\n")
	if err != nil || !p.Equal(a.Public()) || p.Equal(b.Public()) {
		t.Fatal(err)
	}
	if len(p.ID()) != IDSize || bytes.Equal(p.ID(), b.Public().ID()) {
		t.Fatal("id")
	}
}

func TestParsePublicErrors(t *testing.T) {
	good := open(t).Public().Bytes()
	bad := append([]byte{}, good...)
	bad[0] = 9 // not an uncompressed point
	badKEM := append([]byte{}, good...)
	for i := P256PointSize; i < len(badKEM); i++ {
		badKEM[i] = 0xff // coefficients out of range
	}
	for _, s := range []string{
		"x",
		PublicPrefix + "***",
		PublicPrefix + b64.EncodeToString(good[:10]),
		PublicPrefix + b64.EncodeToString(bad),
		PublicPrefix + b64.EncodeToString(badKEM),
	} {
		if _, err := ParsePublic(s); err == nil {
			t.Errorf("ParsePublic(%.20q): want error", s)
		}
	}
}

func TestGenerateFile(t *testing.T) {
	if err := GenerateFile(&bytes.Buffer{}, strings.NewReader("short")); err == nil {
		t.Fatal("short random")
	}
	if err := GenerateFile(errWriter{}, nil); err == nil {
		t.Fatal("write error")
	}
	// An all-ones scalar is above the P-256 order: drawn again.
	r := bytes.NewReader(append(bytes.Repeat([]byte{0xff}, secretSize), bytes.Repeat([]byte{1}, secretSize)...))
	var b bytes.Buffer
	if err := GenerateFile(&b, r); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFile(b.Bytes(), HeapAlloc); err != nil {
		t.Fatal(err)
	}
}

func TestOpenFileErrors(t *testing.T) {
	over := SecretPrefix + b64.EncodeToString(bytes.Repeat([]byte{0xff}, secretSize))
	for _, s := range []string{"", "zsk1.AAAA", SecretPrefix + strings.Repeat("*", b64.EncodedLen(secretSize)), over} {
		if _, err := OpenFile([]byte(s), HeapAlloc); err == nil {
			t.Errorf("OpenFile(%.20q): want error", s)
		}
	}
	var b bytes.Buffer
	GenerateFile(&b, nil)
	data := b.Bytes()
	fail := func(int) ([]byte, func(), error) { return nil, nil, errors.New("alloc") }
	if _, err := OpenFile(data, fail); err == nil {
		t.Fatal("alloc")
	}
	if bytes.Count(data, []byte{0}) != len(data) {
		t.Fatal("data not zeroed")
	}
}

func TestReadPrivate(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "k")
	os.WriteFile(p, []byte("x"), 0o600)
	if b, err := ReadPrivate(p); err != nil || string(b) != "x" {
		t.Fatal(err)
	}
	os.Chmod(p, 0o644)
	if _, err := ReadPrivate(p); err == nil {
		t.Fatal("open mode")
	}
	if _, err := ReadPrivate(filepath.Join(dir, "none")); err == nil {
		t.Fatal("missing")
	}
}
