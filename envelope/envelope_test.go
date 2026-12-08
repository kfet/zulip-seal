package envelope

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

func ring(t *testing.T, epochs ...uint32) *Keyring {
	t.Helper()
	m := map[uint32][]byte{}
	for _, e := range epochs {
		m[e] = bytes.Repeat([]byte{byte(e + 1)}, KeySize)
	}
	k, err := NewKeyring(m)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

var ctx = Context{StreamID: 7, SenderID: 42}

func TestNewKeyringErrors(t *testing.T) {
	if _, err := NewKeyring(nil); err == nil {
		t.Fatal("want error for empty ring")
	}
	if _, err := NewKeyring(map[uint32][]byte{1: {1}}); err == nil {
		t.Fatal("want error for short key")
	}
}

func TestCurrentAndEpochs(t *testing.T) {
	k := ring(t, 3, 1, 2)
	if k.Current() != 3 {
		t.Fatalf("current %d", k.Current())
	}
	if len(k.Epochs()) != 3 {
		t.Fatal("epochs")
	}
}

func TestSealOpenRoundTrip(t *testing.T) {
	k := ring(t, 1, 2)
	p := Payload{Topic: "deploy", Content: "hello **world**", Origin: "w:5", Sender: "Ann"}
	tok, sealed, err := k.Seal(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	if !IsToken(tok) || len(tok) > 60 {
		t.Fatalf("token %q", tok)
	}
	if !strings.HasPrefix(sealed, "zb1.2.") {
		t.Fatalf("sealed %q", sealed)
	}
	if Find("<p>"+sealed+"</p>") != sealed {
		t.Fatal("find in html")
	}
	got, err := k.Open(ctx, tok, "<p>"+sealed+"</p>")
	if err != nil || got != p {
		t.Fatalf("open: %v %+v", err, got)
	}
	// Old epochs still open after rotation.
	old := ring(t, 1)
	tok1, s1, _ := old.Seal(ctx, p)
	if _, err := k.Open(ctx, tok1, s1); err != nil {
		t.Fatal(err)
	}
}

func TestTokenStable(t *testing.T) {
	k := ring(t, 1)
	a, _ := k.Token(1, 7, "x")
	b, _ := k.Token(1, 7, "x")
	c, _ := k.Token(1, 8, "x")
	if a != b || a == c {
		t.Fatal("token derivation")
	}
	if _, err := k.Token(9, 7, "x"); !errors.Is(err, ErrNoKey) {
		t.Fatal(err)
	}
}

func TestOpenErrors(t *testing.T) {
	k := ring(t, 1)
	tok, sealed, _ := k.Seal(ctx, Payload{Topic: "a", Content: "b"})
	cases := map[string]struct {
		c       Context
		tok     string
		content string
		want    error
	}{
		"none":      {ctx, tok, "plain text", ErrMalformed},
		"short":     {ctx, tok, "zb1.1." + strings.Repeat("A", 40), ErrMalformed},
		"badb64":    {ctx, tok, "zb1.1." + strings.Repeat("A", 41), ErrMalformed},
		"epoch":     {ctx, tok, strings.Replace(sealed, "zb1.1.", "zb1.5.", 1), ErrNoKey},
		"sender":    {Context{StreamID: 7, SenderID: 1}, tok, sealed, ErrAuth},
		"wrongtok":  {ctx, "t.AAAAAAAAAAAAAAAAAAAAAA", sealed, ErrAuth},
		"tampered":  {ctx, tok, sealed[:len(sealed)-2] + flip(sealed[len(sealed)-2:]), ErrAuth},
		"streammix": {Context{StreamID: 8, SenderID: 42}, tok, sealed, ErrAuth},
	}
	for name, tc := range cases {
		if _, err := k.Open(tc.c, tc.tok, tc.content); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v want %v", name, err, tc.want)
		}
	}
}

func flip(s string) string {
	if s[0] == 'A' {
		return "B" + s[1:]
	}
	return "A" + s[1:]
}

// sealRaw seals arbitrary bytes, to test payload-level checks in Open.
func sealRaw(t *testing.T, k *Keyring, tok string, pt []byte) string {
	t.Helper()
	km, _ := k.derive(1, ctx.StreamID, "msg")
	nonce := make([]byte, 24)
	ct := mustAEAD(km).Seal(nonce, nonce, pt, aad(1, ctx, tok))
	return "zb1.1." + b64.EncodeToString(ct)
}

func TestOpenBadPayload(t *testing.T) {
	k := ring(t, 1)
	tok, _ := k.Token(1, ctx.StreamID, "real")
	if _, err := k.Open(ctx, tok, sealRaw(t, k, tok, []byte("not json"))); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
	// Valid AEAD under a token that does not match the sealed name.
	s := sealRaw(t, k, tok, []byte(`{"t":"other","c":"x"}`))
	if _, err := k.Open(ctx, tok, s); !errors.Is(err, ErrAuth) {
		t.Fatal(err)
	}
}

func TestSealTooBig(t *testing.T) {
	k := ring(t, 1)
	if _, _, err := k.Seal(ctx, Payload{Content: strings.Repeat("x", MaxPlaintext)}); err == nil {
		t.Fatal("want size error")
	}
}

func TestSplit(t *testing.T) {
	k := ring(t, 1)
	small := Payload{Topic: "t", Content: "hi"}
	if got := Split(small); len(got) != 1 || got[0] != small {
		t.Fatal("small split")
	}
	lines := strings.Repeat(strings.Repeat("a", 99)+"\n", 300)
	runes := "a" + strings.Repeat("ж", 9000)
	ctl := strings.Repeat("\x01", 9000)
	for _, content := range []string{lines, runes, ctl} {
		parts := Split(Payload{Topic: "t", Content: content, Sender: "S"})
		if len(parts) < 2 {
			t.Fatal("expected several parts")
		}
		var joined strings.Builder
		for _, p := range parts {
			if !utf8.ValidString(p.Content) {
				t.Fatal("split inside rune")
			}
			if _, _, err := k.Seal(ctx, p); err != nil {
				t.Fatal(err)
			}
			joined.WriteString(p.Content)
		}
		if joined.String() != content {
			t.Fatal("split lost data")
		}
	}
	// A topic so long that the budget would be below one byte.
	huge := Payload{Topic: strings.Repeat("\x01", MaxPlaintext), Content: "ab"}
	if got := Split(huge); len(got) != 1 {
		t.Fatalf("huge topic: %d parts", len(got))
	}
}

func TestCutPoint(t *testing.T) {
	if cutPoint("abc", 10) != 3 {
		t.Fatal("whole")
	}
}

func TestState(t *testing.T) {
	k := ring(t, 1)
	s := k.SealState("topics", []byte("data"))
	if got, err := k.OpenState("topics", s+"\n"); err != nil || string(got) != "data" {
		t.Fatal(err)
	}
	cases := map[string]error{
		"nope":       ErrMalformed,
		"zs1.x.AAAA": ErrMalformed,
		"zs1.1":      ErrMalformed,
		"zs1.1.!!":   ErrMalformed,
		"zs1.1.AAAA": ErrMalformed,
		strings.Replace(s, "zs1.1.", "zs1.4.", 1): ErrNoKey,
	}
	for in, want := range cases {
		if _, err := k.OpenState("topics", in); !errors.Is(err, want) {
			t.Errorf("%q: %v", in, err)
		}
	}
	if _, err := k.OpenState("other", s); !errors.Is(err, ErrAuth) {
		t.Fatal(err)
	}
}
