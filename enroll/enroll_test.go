package enroll

import (
	"bytes"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	id := NewIdentity()
	w, err := Wrap(id.Recipient+"\n", []byte("1 key\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(w, []byte("BEGIN AGE ENCRYPTED FILE")) {
		t.Fatal("not armored")
	}
	got, err := Unwrap(id.Secret+"\n", w)
	if err != nil || string(got) != "1 key\n" {
		t.Fatal(err, string(got))
	}
}

func TestErrors(t *testing.T) {
	if _, err := Wrap("nope", nil); err == nil {
		t.Fatal("bad recipient")
	}
	if _, err := Unwrap("nope", nil); err == nil {
		t.Fatal("bad identity")
	}
	id := NewIdentity()
	if _, err := Unwrap(id.Secret, []byte("garbage")); err == nil {
		t.Fatal("bad data")
	}
	// Valid header, truncated body: Decrypt succeeds, ReadAll fails.
	w, _ := Wrap(id.Recipient, bytes.Repeat([]byte("x"), 100000))
	lines := bytes.Split(w, []byte("\n"))
	cut := append(bytes.Join(lines[:len(lines)/2], []byte("\n")), []byte("\n-----END AGE ENCRYPTED FILE-----\n")...)
	if _, err := Unwrap(id.Secret, cut); err == nil {
		t.Fatal("truncated")
	}
}
