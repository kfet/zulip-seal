package tpm

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/simulator"
	"github.com/kfet/zulip-seal/device"
	"github.com/kfet/zulip-seal/kem"
)

// realOpen is the production transport, saved before any test swaps it.
var realOpen = Open

// keepOpen hands the one simulator to every session: closing a simulator
// loses its seeds, and with them every key made in it.
type keepOpen struct{ transport.TPMCloser }

func (keepOpen) Close() error { return nil }

// failing fails every command after n of them.
type failing struct {
	transport.TPM
	n *int
}

func (f failing) Send(b []byte) ([]byte, error) {
	// FlushContext (TPM_CC 0x165) always goes through, so a failed
	// command leaves no object behind in the simulator.
	if len(b) >= 10 && b[6] == 0 && b[7] == 0 && b[8] == 0x01 && b[9] == 0x65 {
		return f.TPM.Send(b)
	}
	if *f.n <= 0 {
		return nil, errors.New("tpm gone")
	}
	*f.n--
	return f.TPM.Send(b)
}

func (failing) Close() error { return nil }

func withSim(t *testing.T) transport.TPMCloser {
	t.Helper()
	sim, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatal(err)
	}
	old := Open
	t.Cleanup(func() { Open = old; sim.Close() })
	Open = func(string) (transport.TPMCloser, error) { return keepOpen{sim}, nil }
	return sim
}

func TestCreateAndUse(t *testing.T) {
	withSim(t)
	data, err := Create("sim")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "PRIVATE") {
		t.Fatal("odd")
	}
	path := filepath.Join(t.TempDir(), "k")
	os.WriteFile(path, data, 0o600)
	d, err := LoadFile(path, "sim")
	if err != nil {
		t.Fatal(err)
	}
	if !d.Hardware() {
		t.Fatal("hardware")
	}
	// ECDH matches a software peer.
	peer, _ := ecdh.P256().GenerateKey(rand.Reader)
	z, err := d.ECDH(peer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	want, _ := peer.ECDH(d.Public().EC)
	if !bytes.Equal(z, want) {
		t.Fatal("ecdh differs")
	}
	// The whole hybrid KEM through the TPM.
	w, _ := kem.Wrap([]device.Public{d.Public()}, []byte("i"), []byte("secret"))
	got, err := kem.Unwrap(d, []byte("i"), w)
	if err != nil || string(got) != "secret" {
		t.Fatal(err)
	}
}

func TestLoadErrors(t *testing.T) {
	withSim(t)
	good, _ := Create("sim")
	if _, err := LoadFile(filepath.Join(t.TempDir(), "none"), "sim"); err == nil {
		t.Fatal("missing")
	}
	for name, s := range map[string]string{
		"json":    "{",
		"version": `{"v":2}`,
		"public":  strings.Replace(string(good), `"public": "zpk1.`, `"public": "zpk1.x`, 1),
		"blob":    strings.Replace(string(good), `"ec_public": "`, `"ec_public": "*`, 1),
	} {
		if _, err := Load([]byte(s), "sim"); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	// A blob that decodes but is not a TPM structure.
	d, _ := Load(good, "sim")
	d.blob.ECPub = b64.EncodeToString([]byte{0, 9, 1})
	if _, err := d.ECDH(d.Public().EC); err == nil {
		t.Fatal("bad public blob")
	}
	d, _ = Load(good, "sim")
	d.blob.ECPriv = b64.EncodeToString([]byte{0, 9, 1})
	if _, err := d.ECDH(d.Public().EC); err == nil {
		t.Fatal("bad private blob")
	}
	// Blobs swapped: the seal object is no ECC key, the ECC key holds
	// no sealed data.
	d, _ = Load(good, "sim")
	d.blob.ECPub, d.blob.KEMPub = d.blob.KEMPub, d.blob.ECPub
	d.blob.ECPriv, d.blob.KEMPriv = d.blob.KEMPriv, d.blob.ECPriv
	if _, err := d.ECDH(d.Public().EC); err == nil {
		t.Fatal("ecdh on a data object")
	}
	if _, err := d.Decapsulate(make([]byte, 1088)); err == nil {
		t.Fatal("unseal of a key")
	}
}

func TestTPMFailures(t *testing.T) {
	sim := withSim(t)
	good, _ := Create("sim")
	d, _ := Load(good, "sim")
	old := Open
	if _, err := realOpen(filepath.Join(t.TempDir(), "no-tpm")); err == nil {
		t.Fatal("real open of a missing device")
	}
	Open = func(string) (transport.TPMCloser, error) { return nil, errors.New("no tpm") }
	if _, err := Create("x"); err == nil {
		t.Fatal("open")
	}
	if _, err := d.ECDH(d.Public().EC); err == nil {
		t.Fatal("open")
	}
	// Fail at each command in turn.
	for n := 0; n < 6; n++ {
		k := n
		Open = func(string) (transport.TPMCloser, error) { return failing{sim, &k}, nil }
		if _, err := Create("x"); err == nil && n < 3 {
			t.Errorf("create with %d commands: want error", n)
		}
		k = n
		if _, err := d.ECDH(d.Public().EC); err == nil && n < 3 {
			t.Errorf("ecdh with %d commands: want error", n)
		}
		k = n
		if _, err := d.Decapsulate(make([]byte, 1088)); err == nil && n < 3 {
			t.Errorf("decap with %d commands: want error", n)
		}
	}
	Open = old
	// A sealed object that holds a seed of the wrong size.
	err := session("sim", func(tp transport.TPM, srk tpm2.AuthHandle) error {
		o, err := tpm2.Create{ParentHandle: srk, InPublic: tpm2.New2B(sealTemplate),
			InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
				Data: tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: []byte("short")}),
			}}}.Execute(tp)
		if err != nil {
			return err
		}
		d.blob.KEMPub = b64.EncodeToString(tpm2.Marshal(o.OutPublic))
		d.blob.KEMPriv = b64.EncodeToString(tpm2.Marshal(o.OutPrivate))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Decapsulate(make([]byte, 1088)); err == nil || !strings.Contains(err.Error(), "seed") {
		t.Fatal(err)
	}
}

// TestRealTPM runs against the host TPM when ZULIP_SEAL_TPM is set to
// its path (e.g. /dev/tpmrm0). It is outside the coverage gate's need:
// the simulator covers every line.
func TestRealTPM(t *testing.T) {
	path := os.Getenv("ZULIP_SEAL_TPM")
	if path == "" {
		t.Skip("set ZULIP_SEAL_TPM=/dev/tpmrm0 to test the real TPM")
	}
	data, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	d, err := Load(data, path)
	if err != nil {
		t.Fatal(err)
	}
	w, _ := kem.Wrap([]device.Public{d.Public()}, nil, []byte("secret"))
	got, err := kem.Unwrap(d, nil, w)
	if err != nil || string(got) != "secret" {
		t.Fatal(err)
	}
}
