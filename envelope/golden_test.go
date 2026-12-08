package envelope

import (
	"bytes"
	"testing"
)

// Golden vectors made by zlite-relay v0.1.1. They pin the wire format: a
// change here breaks every deployed edge and bridge.
const (
	goldenToken  = "t.AYS11vZPYmHSyeXF_WGhdA"
	goldenSealed = "zb1.2.q6urq6urq6urq6urq6urq6urq6urq6ur9DqI7Bs_tMdepQ-ByJRHVODktCrFBLayfyDHlTxyu3yL65YQhoN5V7EWvBJXHmK7FpIpaJmRzfBWLxilA5Y-4dvpDBw3EhD1iEc1RgK9gKE"
	goldenToken1 = "t.R1TunGO-NP9DYzoknkW0lA"
	goldenState  = "zs1.2.zc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3N_CmAfOgw8yfsVi48F6VuRagAqNztklgTam46"
)

func goldenRing(t *testing.T) *Keyring {
	k, err := NewKeyring(map[uint32][]byte{1: bytes.Repeat([]byte{0x11}, 32), 2: bytes.Repeat([]byte{0x22}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestGolden(t *testing.T) {
	k := goldenRing(t)
	c := Context{StreamID: 12, SenderID: 34}
	p := Payload{Topic: "design review", Content: "héllo **world**", Origin: "w:9", Sender: "Ann"}
	k.rand = bytes.NewReader(bytes.Repeat([]byte{0xAB}, 24))
	tok, sealed, err := k.Seal(c, p)
	if err != nil || tok != goldenToken || sealed != goldenSealed {
		t.Fatalf("seal: %v %q %q", err, tok, sealed)
	}
	if got, _ := k.Token(1, 12, "design review"); got != goldenToken1 {
		t.Fatalf("token epoch 1: %q", got)
	}
	got, err := goldenRing(t).Open(c, goldenToken, goldenSealed)
	if err != nil || got != p {
		t.Fatalf("open: %v %+v", err, got)
	}
	k.rand = bytes.NewReader(bytes.Repeat([]byte{0xCD}, 24))
	if st := k.SealState("topics", []byte(`{"t.x":"y"}`)); st != goldenState {
		t.Fatalf("state %q", st)
	}
	if pt, err := goldenRing(t).OpenState("topics", goldenState); err != nil || string(pt) != `{"t.x":"y"}` {
		t.Fatalf("open state: %v %q", err, pt)
	}
}
