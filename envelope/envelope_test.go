package envelope

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/kfet/zulip-seal/device"
	"github.com/kfet/zulip-seal/kem"
)

func newDev(t *testing.T) *device.File {
	t.Helper()
	var b bytes.Buffer
	if err := device.GenerateFile(&b, nil); err != nil {
		t.Fatal(err)
	}
	d, err := device.OpenFile(b.Bytes(), device.HeapAlloc)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

const stream = int64(7)

// party is a ring with the descriptors loaded.
func party(t *testing.T, d device.Device, descs ...[]byte) *Ring {
	t.Helper()
	r := NewRing(d, nil)
	for _, desc := range descs {
		if err := r.AddDescriptor(desc); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func descriptor(t *testing.T, e uint32, devs ...device.Device) []byte {
	t.Helper()
	var pubs []device.Public
	for _, d := range devs {
		pubs = append(pubs, d.Public())
	}
	desc, err := NewDescriptor(stream, e, pubs)
	if err != nil {
		t.Fatal(err)
	}
	return desc
}

var ctxBot = Context{StreamID: stream, SenderID: 42}

// post runs the sender protocol: post the bundle when pending, then seal.
func post(t *testing.T, r *Ring, c Context, p Payload) (bundle, token, sealed string) {
	t.Helper()
	if _, b, ok, err := r.Pending(c.StreamID); err != nil {
		t.Fatal(err)
	} else if ok {
		bundle = b
		r.Confirm(c.StreamID)
	}
	token, sealed, err := r.Seal(c, p)
	if err != nil {
		t.Fatal(err)
	}
	return bundle, token, sealed
}

func TestRoundTripTwoParties(t *testing.T) {
	work, home, out := newDev(t), newDev(t), newDev(t)
	desc := descriptor(t, 1, work, home)
	w := party(t, work, desc)
	h := party(t, home, desc)
	defer w.Close()
	if w.Device() != device.Device(work) {
		t.Fatal("device")
	}
	p := Payload{Topic: "deploy", Content: "hello **world**", Origin: "w:5", Sender: "Ann"}
	bundle, tok, sealed := post(t, w, ctxBot, p)
	if bundle == "" || !IsBundle(bundle) || !IsToken(tok) || !strings.HasPrefix(sealed, "zb2.1.") || Find("<p>"+sealed+"</p>") != sealed {
		t.Fatalf("%q %q %q", bundle, tok, sealed)
	}
	// Second message: no new bundle.
	if b2, _, _ := post(t, w, ctxBot, p); b2 != "" {
		t.Fatal("bundle twice")
	}
	var nb *NeedBundleError
	if _, err := h.Open(ctxBot, tok, sealed); !errors.As(err, &nb) || nb.Epoch != 1 || nb.StreamID != stream || nb.Error() == "" {
		t.Fatal(err)
	}
	if err := h.AddBundle(stream, bundle); err != nil {
		t.Fatal(err)
	}
	if err := h.AddBundle(stream, bundle); err != nil { // known: no-op
		t.Fatal(err)
	}
	got, err := h.Open(ctxBot, tok, sealed)
	if err != nil || got != p {
		t.Fatalf("%v %+v", err, got)
	}
	// The writer reads its own message too.
	if got, err := w.Open(ctxBot, tok, sealed); err != nil || got != p {
		t.Fatal(err)
	}
	// The same name gives the same token on both sides.
	if t2, _ := h.Token(stream, 1, "deploy"); t2 != tok {
		t.Fatal("token differs")
	}
	// A party outside the descriptor cannot even load it.
	if err := NewRing(out, nil).AddDescriptor(desc); !errors.Is(err, kem.ErrNotForUs) {
		t.Fatal(err)
	}
	// Binding: sender, stream, token.
	for name, c := range map[string]Context{"sender": {StreamID: stream, SenderID: 43}} {
		if _, err := h.Open(c, tok, sealed); !errors.Is(err, ErrAuth) {
			t.Errorf("%s: %v", name, err)
		}
	}
	other, _ := h.Token(stream, 1, "other")
	if _, err := h.Open(ctxBot, other, sealed); !errors.Is(err, ErrAuth) {
		t.Fatal(err)
	}
	if _, err := h.Open(Context{StreamID: 8, SenderID: 42}, tok, sealed); !errors.Is(err, ErrNoKey) {
		t.Fatal(err)
	}
}

func TestEpochs(t *testing.T) {
	a, b := newDev(t), newDev(t)
	d1, d2 := descriptor(t, 1, a, b), descriptor(t, 2, a, b)
	w := party(t, a, d2, d1)
	h := party(t, b, d1, d2)
	if e, ok := w.Current(stream); !ok || e != 2 {
		t.Fatal(e)
	}
	if got := w.Epochs(stream); len(got) != 2 || got[0] != 1 {
		t.Fatal(got)
	}
	if got := w.Streams(); len(got) != 1 || got[0] != stream {
		t.Fatal(got)
	}
	if _, ok := w.Current(99); ok {
		t.Fatal("current of unknown")
	}
	if err := w.AddDescriptor(d1); err == nil {
		t.Fatal("dup")
	}
	bundle, tok, sealed := post(t, w, ctxBot, Payload{Topic: "x", Content: "y"})
	if !strings.HasPrefix(sealed, "zb2.2.") {
		t.Fatal(sealed)
	}
	h.AddBundle(stream, bundle)
	if _, err := h.Open(ctxBot, tok, sealed); err != nil {
		t.Fatal(err)
	}
	// Keys topic.
	k1, _ := h.KeysToken(stream, 1)
	k2, _ := h.KeysToken(stream, 2)
	if k1 == k2 || !h.IsKeysToken(stream, k1) || !h.IsKeysToken(stream, k2) || h.IsKeysToken(stream, tok) {
		t.Fatal("keys token")
	}
	if kt, _, _, _ := w.Pending(stream); kt != "" {
		t.Fatal("pending after confirm")
	}
	if _, err := h.Token(stream, 9, "x"); !errors.Is(err, ErrNoKey) {
		t.Fatal(err)
	}
	// A message moved to another epoch finds no sender key there.
	e1 := strings.Replace(sealed, "zb2.2.", "zb2.1.", 1)
	var nb *NeedBundleError
	if _, err := h.Open(ctxBot, tok, e1); !errors.As(err, &nb) || nb.Epoch != 1 {
		t.Fatal(err)
	}
}

func TestBundleErrors(t *testing.T) {
	a, b, c := newDev(t), newDev(t), newDev(t)
	desc := descriptor(t, 1, a, b, c)
	w, h := party(t, a, desc), party(t, b, desc)
	_, bundle, _, _ := w.Pending(stream)
	for _, bad := range []string{"x", "zkb2.1.***", "zkb2.1.AAAA"} {
		if err := h.AddBundle(stream, bad); !errors.Is(err, ErrMalformed) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if err := h.AddBundle(99, bundle); !errors.Is(err, ErrNoKey) {
		t.Fatal(err)
	}
	// A bundle made for a recipient set without b: skipped and remembered.
	ab := descriptor(t, 1, a, c)
	w2 := party(t, a, ab)
	_, foreign, _, _ := w2.Pending(stream)
	if err := h.AddBundle(stream, foreign); err == nil {
		// Different descriptor, same epoch: the info (recipients hash)
		// differs, so b's stanza is absent: not for us.
	}
	x := NewRing(b, nil)
	x.AddDescriptor(desc)
	_, own, _, _ := party(t, c, desc).Pending(stream)
	// Remove b's stanza: rebuild a bundle wrapped to a and c only, with
	// the full set's info, so b finds no stanza.
	m := bundleRe.FindStringSubmatch(own)
	body, _ := b64.DecodeString(m[2])
	ep := x.epochs[epochKey{stream, 1}]
	wrap, _ := kem.Wrap([]device.Public{a.Public(), c.Public()}, bundleInfo(stream, 1, ep.rhash, body[:8], body[8:16]), make([]byte, KeySize))
	notOurs := "zkb2.1." + b64.EncodeToString(append(bytes.Clone(body[:16]), wrap...))
	if err := x.AddBundle(stream, notOurs); err != nil {
		t.Fatal(err)
	}
	if err := x.AddBundle(stream, notOurs); err != nil || !x.foreign[sekKey{epochKey{stream, 1}, string(body[:8])}] {
		t.Fatal("not remembered")
	}
	// Tampered stanza for us: an error.
	tam, _ := b64.DecodeString(bundleRe.FindStringSubmatch(bundle)[2])
	size := (len(tam) - 17) / 3
	tam[16+1+2*size-1] ^= 1 // the tag of b's stanza, the second
	if err := h.AddBundle(stream, "zkb2.1."+b64.EncodeToString(tam)); err == nil {
		t.Fatal("tampered")
	}
	// A wrapped secret of the wrong size.
	eph := h.epochs[epochKey{stream, 1}]
	short, _ := kem.Wrap([]device.Public{b.Public()}, bundleInfo(stream, 1, eph.rhash, []byte("ABCDEFGH"), body[8:16]), []byte("short"))
	if err := h.AddBundle(stream, "zkb2.1."+b64.EncodeToString(append(append([]byte("ABCDEFGH"), body[8:16]...), short...))); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
}

func TestDescriptorErrors(t *testing.T) {
	a := newDev(t)
	if _, err := NewDescriptor(0, 1, []device.Public{a.Public()}); err == nil {
		t.Fatal("stream 0")
	}
	if _, err := NewDescriptor(1, 1, []device.Public{a.Public(), a.Public()}); err == nil {
		t.Fatal("dup recipient")
	}
	if _, err := NewDescriptor(1, 1, nil); err == nil {
		t.Fatal("no recipients")
	}
	good := descriptor(t, 1, a)
	var d descriptorJSON
	json.Unmarshal(good, &d)
	mut := func(f func(*descriptorJSON)) []byte {
		x := d
		x.Recipients = append([]string{}, d.Recipients...)
		f(&x)
		b, _ := json.Marshal(x)
		return b
	}
	for name, bad := range map[string][]byte{
		"json":      []byte("{"),
		"version":   mut(func(x *descriptorJSON) { x.V = 2 }),
		"recipient": mut(func(x *descriptorJSON) { x.Recipients[0] = "zpk1.x" }),
		"key b64":   mut(func(x *descriptorJSON) { x.Key = "***" }),
		"epoch":     mut(func(x *descriptorJSON) { x.Epoch = 2 }),
		"none":      mut(func(x *descriptorJSON) { x.Recipients = nil }),
	} {
		if err := NewRing(a, nil).AddDescriptor(bad); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	// A wrapped topic key of the wrong size.
	w, _ := kem.Wrap([]device.Public{a.Public()}, descriptorInfo(stream, 1, RecipientsHash([]device.Public{a.Public()})), []byte("short"))
	bad := mut(func(x *descriptorJSON) { x.Stream = stream; x.Key = b64.EncodeToString(w) })
	if err := NewRing(a, nil).AddDescriptor(bad); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
	// Keys in a region the allocator refuses.
	r := NewRing(a, func(int) ([]byte, func(), error) { return nil, nil, errors.New("no memory") })
	if err := r.AddDescriptor(good); err == nil {
		t.Fatal("alloc")
	}
}

func TestSealErrors(t *testing.T) {
	a := newDev(t)
	r := party(t, a, descriptor(t, 1, a))
	if _, _, err := r.Seal(Context{StreamID: 99}, Payload{}); !errors.Is(err, ErrNoKey) {
		t.Fatal(err)
	}
	if _, _, _, err := r.Pending(99); !errors.Is(err, ErrNoKey) {
		t.Fatal(err)
	}
	r.Confirm(99) // no-op
	if _, _, err := r.Seal(ctxBot, Payload{Content: strings.Repeat("x", MaxPlaintext)}); err == nil {
		t.Fatal("too big")
	}
	// The sender key cannot be kept.
	fails := 0
	r2 := NewRing(a, func(n int) ([]byte, func(), error) {
		fails++
		if fails > 1 {
			return nil, nil, errors.New("no memory")
		}
		return device.HeapAlloc(n)
	})
	r2.AddDescriptor(descriptor(t, 1, a))
	if _, _, err := r2.Seal(ctxBot, Payload{}); err == nil {
		t.Fatal("alloc")
	}
	if _, _, _, err := r2.Pending(stream); err == nil {
		t.Fatal("alloc")
	}
}

func TestOpenErrors(t *testing.T) {
	a := newDev(t)
	r := party(t, a, descriptor(t, 1, a))
	_, tok, sealed := post(t, r, ctxBot, Payload{Topic: "t", Content: "c"})
	for _, bad := range []string{"plain", "zb2.1." + strings.Repeat("*", 50), "zb2.1." + strings.Repeat("A", 41)} {
		if _, err := r.Open(ctxBot, tok, bad); !errors.Is(err, ErrMalformed) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	raw, _ := b64.DecodeString(strings.TrimPrefix(sealed, "zb2.1."))
	raw[len(raw)-1] ^= 1
	if _, err := r.Open(ctxBot, tok, "zb2.1."+b64.EncodeToString(raw)); !errors.Is(err, ErrAuth) {
		t.Fatal(err)
	}
	// Valid AEAD over a payload that is not JSON.
	s := r.own[epochKey{stream, 1}]
	ep := r.epochs[epochKey{stream, 1}]
	nonce := make([]byte, 24)
	body := append(append([]byte(s.id), nonce...), mustAEAD(s.key).Seal(nil, nonce, []byte("{"), aad(1, ctxBot, tok, []byte(s.id), ep.rhash))...)
	if _, err := r.Open(ctxBot, tok, "zb2.1."+b64.EncodeToString(body)); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
	// Sealing with a forged payload that names another topic: the token
	// no longer matches the name.
	fake, _ := json.Marshal(Payload{Topic: "elsewhere"})
	body = append(append([]byte(s.id), nonce...), mustAEAD(s.key).Seal(nil, nonce, fake, aad(1, ctxBot, tok, []byte(s.id), ep.rhash))...)
	if _, err := r.Open(ctxBot, tok, "zb2.1."+b64.EncodeToString(body)); !errors.Is(err, ErrAuth) {
		t.Fatal(err)
	}
}

func TestState(t *testing.T) {
	a, b := newDev(t), newDev(t)
	r := NewRing(a, nil)
	sealed := r.SealState("topics", []byte(`{"x":1}`))
	if !strings.HasPrefix(sealed, "zs2.") || strings.Contains(sealed, "x") && strings.Contains(sealed, `"x"`) {
		t.Fatal(sealed)
	}
	pt, err := r.OpenState("topics", sealed)
	if err != nil || string(pt) != `{"x":1}` {
		t.Fatal(err)
	}
	if _, err := r.OpenState("other", sealed); err == nil {
		t.Fatal("label")
	}
	if _, err := NewRing(b, nil).OpenState("topics", sealed); !errors.Is(err, kem.ErrNotForUs) {
		t.Fatal(err)
	}
	for _, bad := range []string{"x", "zs2.***", "zs2.AAAA"} {
		if _, err := r.OpenState("topics", bad); !errors.Is(err, ErrMalformed) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	raw, _ := b64.DecodeString(strings.TrimPrefix(sealed, "zs2."))
	raw[len(raw)-1] ^= 1
	if _, err := r.OpenState("topics", "zs2."+b64.EncodeToString(raw)); !errors.Is(err, ErrAuth) {
		t.Fatal(err)
	}
}

func TestSplit(t *testing.T) {
	p := Payload{Topic: "t", Origin: "w:1", Sender: "S", Content: strings.Repeat("ab\n", 5000) + strings.Repeat("é", 3000)}
	parts := Split(p)
	var joined string
	for _, q := range parts {
		if !fits(q, q.Content) || !utf8.ValidString(q.Content) {
			t.Fatal("part does not fit")
		}
		joined += q.Content
	}
	if joined != p.Content || len(parts) < 2 {
		t.Fatal("split lost text")
	}
	esc := Payload{Content: strings.Repeat("<", MaxPlaintext)}
	for _, q := range Split(esc) {
		if !fits(q, q.Content) {
			t.Fatal("escaped part does not fit")
		}
	}
	euro := Payload{Content: strings.Repeat("€", 4000)}
	var j string
	for _, q := range Split(euro) {
		j += q.Content
	}
	if j != euro.Content {
		t.Fatal("euro split")
	}
	huge := Payload{Topic: strings.Repeat("t", MaxPlaintext), Content: "x"}
	if len(Split(huge)) != 1 {
		t.Fatal("metadata-only split")
	}
	if cutPoint("abc", 10) != 3 {
		t.Fatal("cut")
	}
	// Invalid UTF-8 with no rune start before the budget: no panic.
	if cutPoint("\x80\x80\x80\x80", 2) != 2 {
		t.Fatal("cut invalid")
	}
	if cutPoint("aé"+strings.Repeat("x", 9), 2) != 1 {
		t.Fatal("cut rune")
	}
}

func TestRecipientsHashOrder(t *testing.T) {
	a, b := newDev(t), newDev(t)
	if !bytes.Equal(RecipientsHash([]device.Public{a.Public(), b.Public()}), RecipientsHash([]device.Public{b.Public(), a.Public()})) {
		t.Fatal("order")
	}
}

func TestBundleKeepFails(t *testing.T) {
	a, b := newDev(t), newDev(t)
	desc := descriptor(t, 1, a, b)
	_, bundle, _, _ := party(t, a, desc).Pending(stream)
	n := 0
	r := NewRing(b, func(k int) ([]byte, func(), error) {
		n++
		if n > 1 {
			return nil, nil, errors.New("no memory")
		}
		return device.HeapAlloc(k)
	})
	if err := r.AddDescriptor(desc); err != nil {
		t.Fatal(err)
	}
	if err := r.AddBundle(stream, bundle); err == nil {
		t.Fatal("alloc")
	}
}
