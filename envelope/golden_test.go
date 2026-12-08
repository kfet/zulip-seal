package envelope

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"testing/cryptotest"

	"github.com/kfet/zulip-seal/device"
)

// The golden vectors pin the wire format: the descriptor, a key bundle,
// a message and sealed state, made with deterministic randomness from
// two fixed devices. A change to any byte breaks every deployed peer;
// such a change needs a new version prefix. Regenerate (deliberately)
// with ZULIP_SEAL_GOLDEN=write.

func goldenDev(t *testing.T, b byte) *device.File {
	t.Helper()
	var buf bytes.Buffer
	if err := device.GenerateFile(&buf, bytes.NewReader(bytes.Repeat([]byte{b}, 96))); err != nil {
		t.Fatal(err)
	}
	d, err := device.OpenFile(buf.Bytes(), device.HeapAlloc)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestGolden(t *testing.T) {
	cryptotest.SetGlobalRandom(t, 1)
	work, home := goldenDev(t, 0x11), goldenDev(t, 0x22)
	desc, err := NewDescriptor(12, 1, []device.Public{work.Public(), home.Public()})
	if err != nil {
		t.Fatal(err)
	}
	w := party(t, work, desc)
	c := Context{StreamID: 12, SenderID: 34}
	p := Payload{Topic: "design review", Content: "héllo **world**", Origin: "w:9", Sender: "Ann"}
	keysTok, bundle, _, err := w.Pending(12)
	if err != nil {
		t.Fatal(err)
	}
	tok, sealed, err := w.Seal(c, p)
	if err != nil {
		t.Fatal(err)
	}
	state := w.SealState("topics", []byte(`{"t.x":"y"}`))
	got := map[string]string{
		"descriptor.json": string(desc),
		"bundle":          keysTok + "\n" + bundle + "\n",
		"message":         tok + "\n" + sealed + "\n",
		"state":           state + "\n",
	}
	dir := filepath.Join("testdata", "golden")
	if os.Getenv("ZULIP_SEAL_GOLDEN") == "write" {
		os.MkdirAll(dir, 0o755)
		for name, v := range got {
			os.WriteFile(filepath.Join(dir, name), []byte(v), 0o644)
		}
	}
	for name, v := range got {
		want, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(want) != v {
			t.Errorf("%s differs from testdata/golden (wire format changed?)", name)
		}
	}
	// The stored vectors open on the other side.
	h := party(t, home, desc)
	if err := h.AddBundle(12, bundle); err != nil {
		t.Fatal(err)
	}
	if got, err := h.Open(c, tok, sealed); err != nil || got != p {
		t.Fatalf("%v %+v", err, got)
	}
	if pt, err := w.OpenState("topics", state); err != nil || string(pt) != `{"t.x":"y"}` {
		t.Fatal(err)
	}
}
