package atomicfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWrite(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	if err := Write(p, []byte("a")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "a" {
		t.Fatal("content")
	}
	if err := Write(filepath.Join(dir, "no", "f"), nil); err == nil {
		t.Fatal("missing dir")
	}
	// Rename over a non-empty directory fails.
	d := filepath.Join(dir, "d")
	os.MkdirAll(filepath.Join(d, "x"), 0o700)
	if err := Write(d, nil); err == nil {
		t.Fatal("rename")
	}
	if _, err := os.Stat(d + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("tmp left")
	}
}
