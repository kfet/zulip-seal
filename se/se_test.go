package se

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kfet/zulip-seal/device"
	"github.com/kfet/zulip-seal/kem"
	"golang.org/x/crypto/chacha20poly1305"
)

// TestMain makes the test binary also a software stand-in for the Swift
// helper, run as "fakehelper". A handle is the key's raw private bytes.
// The name suffix (fakehelper-<mode>) picks a misbehaviour: "nokem" (no Secure Enclave
// ML-KEM), "fail", "garbage", "baddata", "short", "badpoint", "badkem".
func TestMain(m *testing.M) {
	if strings.HasPrefix(filepath.Base(os.Args[0]), "fakehelper") {
		os.Exit(fakeHelper())
	}
	os.Exit(m.Run())
}

func reply(r response) int {
	b, _ := json.Marshal(r)
	os.Stdout.Write(b)
	return 0
}

func fakeHelper() int {
	_, mode, _ := strings.Cut(filepath.Base(os.Args[0]), "-")
	line, _ := bufio.NewReader(os.Stdin).ReadBytes('\n')
	var req request
	json.Unmarshal(line, &req)
	switch mode {
	case "fail":
		fmt.Fprint(os.Stderr, "broken")
		return 3
	case "garbage":
		os.Stdout.WriteString("not json")
		return 0
	case "baddata":
		return reply(response{OK: true, Data: "***"})
	}
	data, _ := b64.DecodeString(req.Data)
	switch req.Cmd {
	case "create-ec":
		k, _ := ecdh.P256().GenerateKey(rand.Reader)
		pub := k.PublicKey().Bytes()
		if mode == "badpoint" {
			pub = pub[:10]
		}
		return reply(response{OK: true, Handle: b64.EncodeToString(k.Bytes()), Data: b64.EncodeToString(pub)})
	case "ecdh":
		raw, _ := b64.DecodeString(req.Handle)
		k, _ := ecdh.P256().NewPrivateKey(raw)
		p, err := ecdh.P256().NewPublicKey(data)
		if err != nil {
			return reply(response{Error: "bad point"})
		}
		z, _ := k.ECDH(p)
		if mode == "short" {
			z = z[:5]
		}
		return reply(response{OK: true, Data: b64.EncodeToString(z)})
	case "create-kem":
		if mode == "nokem" || mode == "short" {
			return reply(response{Error: "SecureEnclave.MLKEM768 needs macOS 26"})
		}
		seed := make([]byte, mlkem.SeedSize)
		rand.Read(seed)
		dk, _ := mlkem.NewDecapsulationKey768(seed)
		pub := dk.EncapsulationKey().Bytes()
		if mode == "badkem" {
			pub = pub[:10]
		}
		return reply(response{OK: true, Handle: b64.EncodeToString(seed), Data: b64.EncodeToString(pub)})
	case "decap":
		seed, _ := b64.DecodeString(req.Handle)
		dk, _ := mlkem.NewDecapsulationKey768(seed)
		ss, err := dk.Decapsulate(data)
		if err != nil {
			return reply(response{Error: err.Error()})
		}
		if mode == "shortss" {
			ss = ss[:3]
		}
		return reply(response{OK: true, Data: b64.EncodeToString(ss)})
	}
	return reply(response{Error: "unknown command"})
}

func helper(t *testing.T, mode string) Helper {
	t.Helper()
	dir := t.TempDir()
	os.Chmod(dir, 0o755)
	exe, _ := os.Executable()
	bin, _ := os.ReadFile(exe)
	p := filepath.Join(dir, "fakehelper-"+mode)
	os.WriteFile(p, bin, 0o700)
	os.Chmod(p, 0o755)
	return Helper{Path: p}
}

func roundTrip(t *testing.T, d *Device) {
	t.Helper()
	w, _ := kem.Wrap([]device.Public{d.Public()}, []byte("i"), []byte("secret"))
	got, err := kem.Unwrap(d, []byte("i"), w)
	if err != nil || string(got) != "secret" {
		t.Fatal(err)
	}
}

func TestModes(t *testing.T) {
	for _, tc := range []struct{ env, mode string }{{"", ModeSE}, {"nokem", ModeWrapped}} {
		h := helper(t, tc.env)
		data, err := Create(h)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "k")
		os.WriteFile(path, data, 0o600)
		d, err := LoadFile(path, h)
		if err != nil {
			t.Fatal(err)
		}
		if d.Mode() != tc.mode || !d.Hardware() {
			t.Fatalf("mode %q", d.Mode())
		}
		roundTrip(t, d)
	}
	if _, err := LoadFile(filepath.Join(t.TempDir(), "none"), Helper{}); err == nil {
		t.Fatal("missing")
	}
}

func TestHelperFailures(t *testing.T) {
	for _, mode := range []string{"fail", "garbage", "baddata", "badpoint", "badkem"} {
		if _, err := Create(helper(t, mode)); err == nil {
			t.Errorf("%s: want error", mode)
		}
	}
	// A working key file, then a helper that misbehaves.
	good, _ := Create(helper(t, ""))
	wrapped, _ := Create(helper(t, "nokem"))
	ct := make([]byte, mlkem.CiphertextSize768)
	for _, mode := range []string{"fail", "short", "shortss"} {
		h := helper(t, mode)
		d, _ := Load(good, h)
		_, eerr := d.ECDH(d.Public().EC)
		_, derr := d.Decapsulate(ct)
		switch mode {
		case "fail":
			if eerr == nil || derr == nil {
				t.Error("fail")
			}
		case "short":
			if eerr == nil {
				t.Error("short ecdh")
			}
			w, _ := Load(wrapped, h)
			if _, err := w.Decapsulate(ct); err == nil {
				t.Error("short ecdh in wrapped mode")
			}
		case "shortss":
			if derr == nil {
				t.Error("short ss")
			}
		}
	}
	// The helper refuses a bad point.
	d, _ := Load(good, helper(t, ""))
	d.fj.ECHandle = b64.EncodeToString([]byte("x"))
	h := helper(t, "")
	d.h = h
	var bad bytes.Buffer
	bad.WriteString("x")
	if _, err := d.h.call(request{Cmd: "ecdh", Handle: d.fj.ECHandle, Data: b64.EncodeToString([]byte{4, 1})}); err == nil {
		t.Fatal("bad point")
	}
	if _, err := h.call(request{Cmd: "nope"}); err == nil {
		t.Fatal("unknown")
	}
}

func TestWrappedSeedFailures(t *testing.T) {
	h := helper(t, "nokem")
	data, _ := Create(h)
	d, _ := Load(data, h)
	ct := make([]byte, mlkem.CiphertextSize768)
	sealed, _ := b64.DecodeString(d.fj.KEMSealed)
	d.fj.KEMSealed = b64.EncodeToString(sealed[:10])
	if _, err := d.Decapsulate(ct); err == nil {
		t.Fatal("short")
	}
	bad := bytes.Clone(sealed)
	bad[0] = 9
	d.fj.KEMSealed = b64.EncodeToString(bad)
	if _, err := d.Decapsulate(ct); err == nil {
		t.Fatal("bad point")
	}
	bad = bytes.Clone(sealed)
	bad[len(bad)-1] ^= 1
	d.fj.KEMSealed = b64.EncodeToString(bad)
	if _, err := d.Decapsulate(ct); err == nil {
		t.Fatal("tampered")
	}
}

func TestLoadErrors(t *testing.T) {
	good, _ := Create(helper(t, ""))
	var fj fileJSON
	json.Unmarshal(good, &fj)
	mut := func(f func(*fileJSON)) []byte {
		x := fj
		f(&x)
		b, _ := json.Marshal(x)
		return b
	}
	for name, b := range map[string][]byte{
		"json":    []byte("{"),
		"version": mut(func(x *fileJSON) { x.V = 2 }),
		"public":  mut(func(x *fileJSON) { x.Public = "zpk1.x" }),
		"mode":    mut(func(x *fileJSON) { x.KEMMode = "other" }),
		"nohand":  mut(func(x *fileJSON) { x.KEMHandle = "" }),
		"sealed":  mut(func(x *fileJSON) { x.KEMMode = ModeWrapped; x.KEMSealed = "***" }),
	} {
		if _, err := Load(b, Helper{}); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestHelperCheck(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0o755)
	write := func(name string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte("x"), 0o700)
		os.Chmod(p, mode)
		return p
	}
	for name, h := range map[string]Helper{
		"relative": {Path: "zulip-seal-se"},
		"missing":  {Path: filepath.Join(dir, "none")},
		"nodir":    {Path: filepath.Join(dir, "none", "x")},
		"noexec":   {Path: write("noexec", 0o644)},
		"writable": {Path: write("gw", 0o775)},
		"dir":      {Path: dir},
	} {
		if err := h.Check(); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	if err := (Helper{Path: write("ok", 0o755)}).Check(); err != nil {
		t.Fatal(err)
	}
	os.Chmod(dir, 0o777)
	defer os.Chmod(dir, 0o755)
	if err := (Helper{Path: filepath.Join(dir, "ok")}).Check(); err == nil || !strings.Contains(err.Error(), "dir") {
		t.Fatal(err)
	}
}

func TestUncheckedHelperAndShortSeed(t *testing.T) {
	if _, err := Create(Helper{Path: "relative"}); err == nil {
		t.Fatal("unchecked helper ran")
	}
	h := helper(t, "nokem")
	data, _ := Create(h)
	d, _ := Load(data, h)
	// Seal a 5-byte seed the way Create seals a real one.
	eph, _ := ecdh.P256().GenerateKey(rand.Reader)
	z, _ := eph.ECDH(d.Public().EC)
	k := seedKey(z, eph.PublicKey().Bytes(), d.Public().EC.Bytes())
	aead, _ := chacha20poly1305.New(k)
	d.fj.KEMSealed = b64.EncodeToString(aead.Seal(eph.PublicKey().Bytes(), make([]byte, 12), []byte("short"), nil))
	if _, err := d.Decapsulate(make([]byte, mlkem.CiphertextSize768)); err == nil || !strings.Contains(err.Error(), "seed") {
		t.Fatal(err)
	}
}
