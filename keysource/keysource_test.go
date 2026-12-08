package keysource

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
	"filippo.io/age/plugin"
	"github.com/kfet/zulip-seal/keyfile"
)

const pluginName = "zstest"

// TestMain makes the test binary also the age plugin "zstest", reached
// through a symlink named age-plugin-zstest. Identity data is an X25519
// identity string; a prefix "ASK " or "CONFIRM " makes the plugin ask
// the client for input first.
func TestMain(m *testing.M) {
	if filepath.Base(os.Args[0]) == "age-plugin-"+pluginName {
		os.Exit(runPlugin())
	}
	os.Exit(m.Run())
}

type askIdentity struct {
	p    *plugin.Plugin
	mode string
	id   age.Identity
}

func (a *askIdentity) Unwrap(s []*age.Stanza) ([]byte, error) {
	switch a.mode {
	case "ASK":
		if _, err := a.p.RequestValue("pin", true); err != nil {
			return nil, err
		}
	case "CONFIRM":
		if _, err := a.p.Confirm("touch?", "yes", "no"); err != nil {
			return nil, err
		}
	case "MSG":
		_ = a.p.DisplayMessage("hello")
	}
	return a.id.Unwrap(s)
}

func runPlugin() int {
	p, _ := plugin.New(pluginName)
	p.HandleIdentity(func(data []byte) (age.Identity, error) {
		mode, rest, ok := strings.Cut(string(data), " ")
		if !ok {
			mode, rest = "", string(data)
		}
		id, err := age.ParseX25519Identity(rest)
		if err != nil {
			return nil, err
		}
		return &askIdentity{p: p, mode: mode, id: id}, nil
	})
	return p.Main()
}

type rig struct {
	dir, pluginDir, keyFile, encFile string
	x                                *age.X25519Identity
	key                              []byte
}

func newRig(t *testing.T) *rig {
	t.Helper()
	dir := t.TempDir()
	r := &rig{dir: dir, pluginDir: filepath.Join(dir, "bin")}
	os.Mkdir(r.pluginDir, 0o755)
	os.Chmod(r.pluginDir, 0o755)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	pp := filepath.Join(r.pluginDir, "age-plugin-"+pluginName)
	if err := os.WriteFile(pp, bin, 0o700); err != nil {
		t.Fatal(err)
	}
	os.Chmod(pp, 0o755)
	var kb bytes.Buffer
	keyfile.Generate(&kb, 1, nil)
	r.key = kb.Bytes()
	r.keyFile = filepath.Join(dir, "plain.keys")
	os.WriteFile(r.keyFile, r.key, 0o600)
	r.x, _ = age.GenerateX25519Identity()
	var enc bytes.Buffer
	w, _ := age.Encrypt(&enc, r.x.Recipient())
	w.Write(r.key)
	w.Close()
	r.encFile = filepath.Join(dir, "keys.age")
	os.WriteFile(r.encFile, enc.Bytes(), 0o600)
	return r
}

func (r *rig) identity(t *testing.T, mode string) string {
	t.Helper()
	data := r.x.String()
	if mode != "" {
		data = mode + " " + data
	}
	p := filepath.Join(r.dir, "id-"+mode)
	os.WriteFile(p, []byte("# comment\n\n"+plugin.EncodeIdentity(pluginName, []byte(data))+"\n"), 0o600)
	return p
}

func env(m map[string]string) Getenv { return func(k string) string { return m[k] } }

func TestAgePluginRoundTrip(t *testing.T) {
	r := newRig(t)
	s := Source{Age: &Age{File: r.encFile, Identity: r.identity(t, ""), PluginDir: r.pluginDir}}
	if err := s.Check(env(nil)); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", "/nowhere")
	got, err := s.Read(env(nil))
	if err != nil || !bytes.Equal(got, r.key) {
		t.Fatalf("%v %q", err, got)
	}
	if os.Getenv("PATH") != "/nowhere" {
		t.Fatal("PATH not restored")
	}
	// Armored, with a plugin that shows a message.
	var arm bytes.Buffer
	aw := armor.NewWriter(&arm)
	w, _ := age.Encrypt(aw, r.x.Recipient())
	w.Write(r.key)
	w.Close()
	aw.Close()
	os.WriteFile(r.encFile, arm.Bytes(), 0o600)
	s.Age.Identity = r.identity(t, "MSG")
	if got, err := s.Read(env(nil)); err != nil || !bytes.Equal(got, r.key) {
		t.Fatalf("armored: %v", err)
	}
	// With PATH unset before, it is unset after.
	os.Unsetenv("PATH")
	if _, err := s.Read(env(nil)); err != nil {
		t.Fatal(err)
	}
	if _, had := os.LookupEnv("PATH"); had {
		t.Fatal("PATH set")
	}
}

func TestAgePluginNeedsNoUser(t *testing.T) {
	r := newRig(t)
	for _, mode := range []string{"ASK", "CONFIRM"} {
		s := Source{Age: &Age{File: r.encFile, Identity: r.identity(t, mode), PluginDir: r.pluginDir}}
		if _, err := s.Read(env(nil)); err == nil {
			t.Fatalf("%s: %v", mode, err)
		}
	}
}

func TestNativeIdentityIsInsecureButReads(t *testing.T) {
	r := newRig(t)
	id := filepath.Join(r.dir, "x.id")
	os.WriteFile(id, []byte(r.x.String()+"\n"), 0o600)
	s := Source{Age: &Age{File: r.encFile, Identity: id}}
	if err := s.Check(env(nil)); !errors.Is(err, ErrInsecure) {
		t.Fatal(err)
	}
	if got, err := s.Read(env(nil)); err != nil || !bytes.Equal(got, r.key) {
		t.Fatal(err)
	}
}

func TestPlainAndCredential(t *testing.T) {
	r := newRig(t)
	s := Source{File: r.keyFile}
	if err := s.Check(env(nil)); !errors.Is(err, ErrInsecure) {
		t.Fatal(err)
	}
	if got, err := s.Read(env(nil)); err != nil || !bytes.Equal(got, r.key) {
		t.Fatal(err)
	}
	if err := (Source{File: filepath.Join(r.dir, "none")}).Check(env(nil)); err == nil || errors.Is(err, ErrInsecure) {
		t.Fatal(err)
	}

	cred := Source{Credential: "stream"}
	if err := cred.Check(env(nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := cred.Read(env(nil)); !errors.Is(err, ErrNoCredentials) {
		t.Fatal(err)
	}
	cd := filepath.Join(r.dir, "creds")
	os.Mkdir(cd, 0o700)
	e := env(map[string]string{"CREDENTIALS_DIRECTORY": cd})
	if err := cred.Check(e); err == nil {
		t.Fatal("missing credential")
	}
	os.WriteFile(filepath.Join(cd, "stream"), r.key, 0o400)
	if err := cred.Check(e); err != nil {
		t.Fatal(err)
	}
	if got, err := cred.Read(e); err != nil || !bytes.Equal(got, r.key) {
		t.Fatal(err)
	}
}

func TestValidate(t *testing.T) {
	for i, s := range []Source{
		{},
		{File: "a", Credential: "b"},
		{Age: &Age{File: "a"}},
		{Age: &Age{File: "a", Identity: "i", PluginDir: "rel"}},
		{Credential: "a/b"},
		{Credential: ".."},
	} {
		if s.Validate() == nil {
			t.Errorf("case %d: want error", i)
		}
		if s.Check(env(nil)) == nil {
			t.Errorf("case %d: Check: want error", i)
		}
		if _, err := s.Read(env(nil)); err == nil {
			t.Errorf("case %d: Read: want error", i)
		}
	}
}

func TestAgeFailures(t *testing.T) {
	r := newRig(t)
	good := r.identity(t, "")
	write := func(name, body string, mode os.FileMode) string {
		p := filepath.Join(r.dir, name)
		os.WriteFile(p, []byte(body), mode)
		return p
	}
	two := write("two", r.x.String()+"\n"+r.x.String()+"\n", 0o600)
	none := write("none.id", "# only a comment\n", 0o600)
	badx := write("badx", "AGE-SECRET-KEY-1XYZ\n", 0o600)
	badp := write("badp", "AGE-PLUGIN-1XYZ\n", 0o600)
	open := write("open", r.x.String()+"\n", 0o644)
	missing := filepath.Join(r.dir, "missing")

	check := func(name string, a Age, want string) {
		t.Helper()
		s := Source{Age: &a}
		if err := s.Check(env(nil)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: Check: %v", name, err)
		}
	}
	read := func(name string, a Age, want string) {
		t.Helper()
		s := Source{Age: &a}
		if _, err := s.Read(env(nil)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: Read: %v", name, err)
		}
	}
	for _, c := range []struct {
		name, id, want string
	}{
		{"two", two, "more than one"},
		{"none", none, "no identity"},
		{"bad x25519", badx, "keysource"},
		{"bad plugin", badp, "keysource"},
		{"open mode", open, "too open"},
		{"missing", missing, "no such file"},
	} {
		check(c.name, Age{File: r.encFile, Identity: c.id, PluginDir: r.pluginDir}, c.want)
		read(c.name, Age{File: r.encFile, Identity: c.id, PluginDir: r.pluginDir}, c.want)
	}
	check("enc missing", Age{File: missing, Identity: good, PluginDir: r.pluginDir}, "no such file")
	read("enc missing", Age{File: missing, Identity: good, PluginDir: r.pluginDir}, "no such file")
	check("no plugin dir", Age{File: r.encFile, Identity: good}, "plugin dir")
	empty := filepath.Join(r.dir, "empty")
	os.Mkdir(empty, 0o755)
	os.Chmod(empty, 0o755)
	check("plugin missing", Age{File: r.encFile, Identity: good, PluginDir: empty}, "plugin")
	read("plugin missing", Age{File: r.encFile, Identity: good, PluginDir: empty}, "plugin")

	// Wrong key: the age file is for another identity.
	other, _ := age.GenerateX25519Identity()
	otherID := write("other", other.String()+"\n", 0o600)
	read("wrong identity", Age{File: r.encFile, Identity: otherID}, "unwrap")
	// Truncated payload: the header opens, the body does not.
	enc, _ := os.ReadFile(r.encFile)
	trunc := write("trunc.age", string(enc[:len(enc)-5]), 0o600)
	x := write("x.id", r.x.String()+"\n", 0o600)
	read("truncated", Age{File: trunc, Identity: x}, "unwrap")
}

func TestCheckPlugin(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0o755)
	write := func(name string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte("#!/bin/sh\n"), 0o700)
		os.Chmod(p, mode)
		return p
	}
	if err := checkPlugin(write("ok", 0o755)); err != nil {
		t.Fatal(err)
	}
	if err := checkPlugin(write("noexec", 0o644)); err == nil {
		t.Fatal("noexec")
	}
	if err := checkPlugin(write("gw", 0o775)); err == nil || !strings.Contains(err.Error(), "writable") {
		t.Fatal(err)
	}
	if err := checkPlugin(dir); err == nil {
		t.Fatal("dir")
	}
	if err := checkPlugin(filepath.Join(dir, "none", "x")); err == nil || !strings.Contains(err.Error(), "plugin dir") {
		t.Fatal(err)
	}
	os.Chmod(dir, 0o777)
	defer os.Chmod(dir, 0o755)
	if err := checkPlugin(filepath.Join(dir, "ok")); err == nil || !strings.Contains(err.Error(), "plugin dir") {
		t.Fatal(err)
	}
}
