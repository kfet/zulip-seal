//go:build darwin

package secmem

import "testing"

func TestDarwinNew(t *testing.T) {
	b, err := New(64)
	if err != nil {
		t.Fatal(err)
	}
	copy(b.Bytes(), "secret")
	b.Destroy()
	if _, err := New(0); err == nil {
		t.Fatal("size 0")
	}
}
