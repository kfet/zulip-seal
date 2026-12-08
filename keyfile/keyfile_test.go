package keyfile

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

func TestGenerateParse(t *testing.T) {
	var buf bytes.Buffer
	if err := Generate(&buf, 1, nil); err != nil {
		t.Fatal(err)
	}
	if err := Generate(&buf, 2, bytes.NewReader(bytes.Repeat([]byte{7}, 32))); err != nil {
		t.Fatal(err)
	}
	data := append([]byte("# comment\n\n"), buf.Bytes()...)
	k, release, err := Parse(data, HeapAlloc)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if k.Current() != 2 || len(k.Epochs()) != 2 {
		t.Fatal("keyring")
	}
	if bytes.Count(data, []byte{0}) != len(data) {
		t.Fatal("data not zeroed")
	}
}

func TestGenerateErrors(t *testing.T) {
	if err := Generate(&bytes.Buffer{}, 1, strings.NewReader("short")); err == nil {
		t.Fatal("short random")
	}
	if err := Generate(errWriter{}, 1, nil); err == nil {
		t.Fatal("write error")
	}
}

func TestParseErrors(t *testing.T) {
	good := "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
	cases := []string{
		"",
		"1",
		"x " + good,
		"1 AAAA",
		"1 " + good[:42] + "*",
		"1 " + good + "\n1 " + good,
	}
	for _, c := range cases {
		if _, _, err := Parse([]byte(c), HeapAlloc); err == nil {
			t.Errorf("Parse(%q): want error", c)
		}
	}
	fail := func(int) ([]byte, func(), error) { return nil, nil, errors.New("alloc") }
	if _, _, err := Parse([]byte("1 "+good), fail); err == nil {
		t.Fatal("alloc error")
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
