package topiccache

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/kfet/zulip-seal/device"
	"github.com/kfet/zulip-seal/envelope"
)

func ring(t *testing.T) *envelope.Ring {
	var b bytes.Buffer
	if err := device.GenerateFile(&b, nil); err != nil {
		t.Fatal(err)
	}
	d, err := device.OpenFile(b.Bytes(), device.HeapAlloc)
	if err != nil {
		t.Fatal(err)
	}
	return envelope.NewRing(d, nil)
}

func TestCache(t *testing.T) {
	k := ring(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "topics")

	c, err := Load(p, k)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Save(p, k); err != nil { // not dirty: no file
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("clean save wrote")
	}
	c.Put("t.a", "alpha")
	c.Put("t.a", "alpha")
	if err := c.Save(p, k); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if bytes.Contains(b, []byte("alpha")) {
		t.Fatal("plaintext in state")
	}
	c2, err := Load(p, k)
	if err != nil {
		t.Fatal(err)
	}
	if n, ok := c2.Name("t.a"); !ok || n != "alpha" {
		t.Fatal(n, ok)
	}
	if _, ok := c2.Name("t.b"); ok {
		t.Fatal("unknown")
	}
}

func TestLoadSaveErrors(t *testing.T) {
	k := ring(t)
	dir := t.TempDir()
	if _, err := Load(dir, k); err == nil {
		t.Fatal("read dir")
	}
	p := filepath.Join(dir, "x")
	os.WriteFile(p, []byte("garbage"), 0o600)
	if _, err := Load(p, k); err == nil {
		t.Fatal("garbage")
	}
	os.WriteFile(p, []byte(k.SealState("topics", []byte("[1]"))), 0o600)
	if _, err := Load(p, k); err == nil {
		t.Fatal("bad json")
	}
	c := New()
	c.Put("a", "b")
	if err := c.Save(filepath.Join(dir, "no", "x"), k); err == nil {
		t.Fatal("save error")
	}
}
