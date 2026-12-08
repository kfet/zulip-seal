package devconf

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kfet/zulip-seal/device"
	"github.com/kfet/zulip-seal/envelope"
	"github.com/kfet/zulip-seal/se"
)

// fixture writes a file device key and one descriptor for it.
func fixture(t *testing.T) (Config, device.Device) {
	t.Helper()
	dir := t.TempDir()
	var buf bytes.Buffer
	if err := device.GenerateFile(&buf, nil); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "device.json")
	if err := os.WriteFile(key, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := device.OpenFile(buf.Bytes(), device.HeapAlloc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Close)
	desc, err := envelope.NewDescriptor(7, 1, []device.Public{f.Public()})
	if err != nil {
		t.Fatal(err)
	}
	dp := filepath.Join(dir, "desc.json")
	if err := os.WriteFile(dp, desc, 0o600); err != nil {
		t.Fatal(err)
	}
	return Config{Backend: File, KeyFile: key, Insecure: true, Descriptors: []string{dp}}, f
}

func TestValidate(t *testing.T) {
	ok := Config{Backend: TPM, KeyFile: "k", Descriptors: []string{"d"}}
	if err := ok.Validate(true); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		c    Config
		hw   bool
		want string
	}{
		{Config{Backend: File, KeyFile: "k", Descriptors: []string{"d"}}, false, "or set insecure"},
		{Config{Backend: File, KeyFile: "k", Insecure: true, Descriptors: []string{"d"}}, true, "plain file"},
		{Config{Backend: "x"}, false, "backend \"x\""},
		{Config{Backend: TPM}, false, "key_file is required"},
		{Config{Backend: SE, KeyFile: "k", Helper: "rel", Descriptors: []string{"d"}}, false, "absolute path"},
		{Config{Backend: TPM, KeyFile: "k"}, false, "descriptors is empty"},
	}
	for _, tc := range cases {
		err := tc.c.Validate(tc.hw)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: got %v, want %q", tc.c, err, tc.want)
		}
	}
	err := Config{Backend: File, KeyFile: "k", Descriptors: []string{"d"}}.Validate(true)
	if !errors.Is(err, ErrInsecure) || strings.Contains(err.Error(), "or set insecure") {
		t.Fatalf("hardware required: %v", err)
	}
}

func TestCheck(t *testing.T) {
	c, _ := fixture(t)
	if err := c.Check(false); err != nil {
		t.Fatal(err)
	}
	if err := c.Check(true); !errors.Is(err, ErrInsecure) {
		t.Fatalf("got %v", err)
	}
	bad := c
	bad.KeyFile = filepath.Join(t.TempDir(), "missing")
	bad.Descriptors = []string{filepath.Join(t.TempDir(), "missing")}
	if err := bad.Check(false); err == nil || !strings.Contains(err.Error(), "descriptor") {
		t.Fatalf("got %v", err)
	}
	s := c
	s.Backend, s.Helper = SE, filepath.Join(t.TempDir(), "missing")
	if err := s.Check(false); err == nil || !strings.Contains(err.Error(), "se: helper") {
		t.Fatalf("got %v", err)
	}
}

func TestTPMPath(t *testing.T) {
	if (Config{}).TPMPath() == "" {
		t.Fatal("no default")
	}
	if (Config{TPM: "/x"}).TPMPath() != "/x" {
		t.Fatal("override")
	}
}

func TestOpenFile(t *testing.T) {
	c, f := fixture(t)
	d, closeDev, err := c.Open(false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeDev()
	if !d.Public().Equal(f.Public()) {
		t.Fatal("wrong key")
	}
	if _, _, err := c.Open(true, nil); !errors.Is(err, ErrInsecure) {
		t.Fatalf("got %v", err)
	}
	m := c
	m.KeyFile = filepath.Join(t.TempDir(), "missing")
	if _, _, err := m.Open(false, nil); err == nil {
		t.Fatal("missing key file")
	}
	g := c
	g.KeyFile = filepath.Join(t.TempDir(), "garbage")
	if err := os.WriteFile(g.KeyFile, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := g.Open(false, nil); err == nil {
		t.Fatal("garbage key file")
	}
}

func TestOpenHardware(t *testing.T) {
	c, f := fixture(t)
	oldT, oldS := tpmLoad, seLoad
	t.Cleanup(func() { tpmLoad, seLoad = oldT, oldS })
	var gotPath string
	tpmLoad = func(_ []byte, p string) (device.Device, error) { gotPath = p; return f, nil }
	seLoad = func(_ []byte, h se.Helper) (device.Device, error) { gotPath = h.Path; return f, nil }

	tc := c
	tc.Backend, tc.TPM = TPM, "/dev/x"
	d, closeDev, err := tc.Open(true, nil)
	if err != nil || d != f || gotPath != "/dev/x" {
		t.Fatalf("tpm: %v %v", err, gotPath)
	}
	closeDev()

	sc := c
	sc.Backend, sc.Helper = SE, "/opt/h"
	if d, closeDev, err = sc.Open(true, nil); err != nil || d != f || gotPath != "/opt/h" {
		t.Fatalf("se: %v %v", err, gotPath)
	}
	closeDev()
}

func TestRealLoadersFail(t *testing.T) {
	// Bad data fails before any hardware is touched, and the error path
	// returns a nil interface, not a nil pointer in an interface.
	if d, err := tpmLoad([]byte("{"), "/nonexistent"); err == nil || d != nil {
		t.Fatalf("tpm: %v %v", d, err)
	}
	if d, err := seLoad([]byte("{"), se.Helper{Path: "/nonexistent"}); err == nil || d != nil {
		t.Fatalf("se: %v %v", d, err)
	}
	if d, err := hw(f0(), nil); err != nil || d == nil {
		t.Fatalf("hw: %v %v", d, err)
	}
}

func f0() *device.File {
	var buf bytes.Buffer
	_ = device.GenerateFile(&buf, nil)
	f, _ := device.OpenFile(buf.Bytes(), device.HeapAlloc)
	return f
}

func TestRing(t *testing.T) {
	c, _ := fixture(t)
	r, release, err := c.Ring(false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if e, ok := r.Current(7); !ok || e != 1 {
		t.Fatalf("epoch %d %v", e, ok)
	}
	release()

	if _, _, err := c.Ring(true, nil); !errors.Is(err, ErrInsecure) {
		t.Fatalf("got %v", err)
	}
	m := c
	m.Descriptors = []string{filepath.Join(t.TempDir(), "missing")}
	if _, _, err := m.Ring(false, nil); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("got %v", err)
	}
	b := c
	b.Descriptors = []string{c.KeyFile} // not a descriptor
	if _, _, err := b.Ring(false, nil); err == nil {
		t.Fatal("bad descriptor accepted")
	}
}
