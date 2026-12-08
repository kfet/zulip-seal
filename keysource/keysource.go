// Package keysource reads a key file (see package keyfile) from where it
// is kept at rest:
//
//   - Age: the key file encrypted with age to a hardware-backed plugin
//     identity — age-plugin-se on macOS (a Secure Enclave P-256 key that
//     cannot leave the device), age-plugin-tpm on Linux. The plugin
//     unwraps it at start. No cgo.
//   - Credential: a systemd credential, decrypted by systemd (for
//     example with `systemd-creds encrypt --with-key=tpm2`) and passed in
//     $CREDENTIALS_DIRECTORY.
//   - File: the plain key file. Insecure: it is allowed only when the
//     caller says so.
//
// An Age source with a native X25519 identity file is insecure too: the
// identity on disk opens the key file.
package keysource

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"filippo.io/age"
	"filippo.io/age/armor"
	"filippo.io/age/plugin"
	"github.com/kfet/zulip-seal/keyfile"
)

// Source says where a key file is. Exactly one of File, Age and
// Credential is set.
type Source struct {
	// File is a plain key file (mode 0600).
	File string
	// Age is an age-encrypted key file.
	Age *Age
	// Credential is the name of a systemd credential.
	Credential string
}

// Age is a key file encrypted with age.
type Age struct {
	// File is the encrypted key file (binary or armored).
	File string
	// Identity is the identity file (mode 0600): a plugin identity
	// ("AGE-PLUGIN-...") or, insecurely, a native X25519 identity.
	Identity string
	// PluginDir is the absolute directory that holds the plugin binary
	// (age-plugin-<name>). The plugin is looked up there and nowhere
	// else, so a service with a short PATH (launchd) still finds it,
	// and nothing earlier on PATH can stand in for it.
	PluginDir string
}

// Getenv reads the environment (os.Getenv in production).
type Getenv func(string) string

var (
	// ErrInsecure means the source keeps the key in plaintext at rest.
	ErrInsecure = errors.New("keysource: the key is in plaintext at rest")
	// ErrNoCredentials means $CREDENTIALS_DIRECTORY is not set: the
	// process does not run under a systemd unit with the credential.
	ErrNoCredentials = errors.New("keysource: $CREDENTIALS_DIRECTORY is not set (not under a systemd unit with LoadCredential)")
)

// Validate checks the shape of s without touching the disk.
func (s Source) Validate() error {
	n := 0
	for _, set := range []bool{s.File != "", s.Age != nil, s.Credential != ""} {
		if set {
			n++
		}
	}
	if n != 1 {
		return errors.New("keysource: set exactly one of a key file, an age file or a systemd credential")
	}
	if a := s.Age; a != nil {
		if a.File == "" || a.Identity == "" {
			return errors.New("keysource: age needs a file and an identity")
		}
		if a.PluginDir != "" && !filepath.IsAbs(a.PluginDir) {
			return fmt.Errorf("keysource: plugin dir %q must be absolute", a.PluginDir)
		}
	}
	if strings.ContainsAny(s.Credential, "/\x00") || s.Credential == "." || s.Credential == ".." {
		return fmt.Errorf("keysource: bad credential name %q", s.Credential)
	}
	return nil
}

// Check checks s against the disk without unwrapping the key: the files
// exist with safe modes, the identity parses, and the plugin binary is
// in PluginDir and is not writable by group or others. It returns
// ErrInsecure (wrapped) for a source that keeps the key in plaintext at
// rest, after every other check passed. A Credential is checked only
// when $CREDENTIALS_DIRECTORY is set.
func (s Source) Check(getenv Getenv) error {
	if err := s.Validate(); err != nil {
		return err
	}
	switch {
	case s.File != "":
		data, err := keyfile.ReadPrivate(s.File)
		clear(data)
		if err != nil {
			return err
		}
		return fmt.Errorf("%w: plain key file %s", ErrInsecure, s.File)
	case s.Credential != "":
		dir := getenv("CREDENTIALS_DIRECTORY")
		if dir == "" {
			return nil
		}
		_, err := os.Stat(filepath.Join(dir, s.Credential))
		return err
	}
	a := s.Age
	if _, err := os.Stat(a.File); err != nil {
		return err
	}
	name, err := a.identity()
	if err != nil {
		return err
	}
	if name == "" {
		return fmt.Errorf("%w: native age identity %s", ErrInsecure, a.Identity)
	}
	if a.PluginDir == "" {
		return fmt.Errorf("keysource: identity %s needs a plugin dir for age-plugin-%s", a.Identity, name)
	}
	return checkPlugin(filepath.Join(a.PluginDir, "age-plugin-"+name))
}

// checkPlugin refuses a plugin binary that is missing, or that group or
// others can write or replace (through its directory): it unwraps the key, so it is as trusted as the
// caller.
func checkPlugin(path string) error {
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("keysource: plugin dir: %w", err)
	}
	if dir.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("keysource: plugin dir %s is writable by group or others (mode %v): the plugin could be replaced", filepath.Dir(path), dir.Mode().Perm())
	}
	st, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("keysource: plugin: %w", err)
	}
	if st.IsDir() || st.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("keysource: plugin %s is not an executable file", path)
	}
	if st.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("keysource: plugin %s is writable by group or others (mode %v)", path, st.Mode().Perm())
	}
	return nil
}

// identity reads the identity file and returns the plugin name, or ""
// for a native X25519 identity.
func (a *Age) identity() (string, error) {
	data, err := keyfile.ReadPrivate(a.Identity)
	defer clear(data)
	if err != nil {
		return "", err
	}
	line, err := identityLine(data)
	if err != nil {
		return "", fmt.Errorf("keysource: %s: %w", a.Identity, err)
	}
	if !strings.HasPrefix(line, "AGE-PLUGIN-") {
		if _, err := age.ParseX25519Identity(line); err != nil {
			return "", fmt.Errorf("keysource: %s: %w", a.Identity, err)
		}
		return "", nil
	}
	id, err := plugin.NewIdentity(line, nil)
	if err != nil {
		return "", fmt.Errorf("keysource: %s: %w", a.Identity, err)
	}
	return id.Name(), nil
}

// identityLine returns the one identity in data; comments and blank
// lines are skipped.
func identityLine(data []byte) (string, error) {
	var found string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if found != "" {
			return "", errors.New("more than one identity")
		}
		found = l
	}
	if found == "" {
		return "", errors.New("no identity")
	}
	return found, nil
}

// pathMu serialises the PATH switch of Read: age resolves the plugin
// through PATH.
var pathMu sync.Mutex

// Read returns the key file bytes. The caller parses them (see
// keyfile.Parse, which zeroes them). It reads an insecure source too:
// refusing one is the caller's policy, through Check.
func (s Source) Read(getenv Getenv) ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	switch {
	case s.File != "":
		return keyfile.ReadPrivate(s.File)
	case s.Credential != "":
		dir := getenv("CREDENTIALS_DIRECTORY")
		if dir == "" {
			return nil, ErrNoCredentials
		}
		return os.ReadFile(filepath.Join(dir, s.Credential))
	}
	return s.Age.read()
}

func (a *Age) read() ([]byte, error) {
	data, err := keyfile.ReadPrivate(a.Identity)
	defer clear(data)
	if err != nil {
		return nil, err
	}
	line, err := identityLine(data)
	if err != nil {
		return nil, fmt.Errorf("keysource: %s: %w", a.Identity, err)
	}
	var id age.Identity
	if strings.HasPrefix(line, "AGE-PLUGIN-") {
		p, err := plugin.NewIdentity(line, noUI)
		if err != nil {
			return nil, fmt.Errorf("keysource: %s: %w", a.Identity, err)
		}
		if err := checkPlugin(filepath.Join(a.PluginDir, "age-plugin-"+p.Name())); err != nil {
			return nil, err
		}
		id = p
	} else {
		x, err := age.ParseX25519Identity(line)
		if err != nil {
			return nil, fmt.Errorf("keysource: %s: %w", a.Identity, err)
		}
		id = x
	}
	enc, err := os.ReadFile(a.File)
	if err != nil {
		return nil, err
	}
	var r io.Reader = bytes.NewReader(enc)
	if bytes.HasPrefix(bytes.TrimSpace(enc), []byte(armor.Header)) {
		r = armor.NewReader(bytes.NewReader(bytes.TrimSpace(enc)))
	}
	pathMu.Lock()
	defer pathMu.Unlock()
	if a.PluginDir != "" {
		old, had := os.LookupEnv("PATH")
		os.Setenv("PATH", a.PluginDir)
		defer func() {
			if had {
				os.Setenv("PATH", old)
			} else {
				os.Unsetenv("PATH")
			}
		}()
	}
	dr, err := age.Decrypt(r, id)
	if err != nil {
		return nil, fmt.Errorf("keysource: unwrap %s: %w", a.File, err)
	}
	out, err := io.ReadAll(dr)
	if err != nil {
		clear(out)
		return nil, fmt.Errorf("keysource: unwrap %s: %w", a.File, err)
	}
	return out, nil
}

// noUI answers a plugin that asks for input: a service has no user. A
// plugin identity for a service must need no touch and no PIN.
var noUI = &plugin.ClientUI{
	DisplayMessage: func(name, msg string) error { return nil },
	RequestValue: func(name, prompt string, secret bool) (string, error) {
		return "", fmt.Errorf("keysource: plugin %s asks for input, but there is no user: use an identity with no access control", name)
	},
	Confirm: func(name, prompt, yes, no string) (bool, error) {
		return false, fmt.Errorf("keysource: plugin %s asks for a confirmation, but there is no user", name)
	},
}
