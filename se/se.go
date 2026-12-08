// Package se is the macOS Secure Enclave backend of package device.
//
// The Go program has no cgo, so it talks to a small helper program,
// zulip-seal-se (source: se/helper/main.swift), over stdin and stdout.
// The helper uses CryptoKit:
//
//   - The P-256 key is a SecureEnclave.P256.KeyAgreement key: made in the
//     Secure Enclave, bound to this Mac, not exportable. Every ECDH runs
//     in the Secure Enclave. The key file holds only its handle
//     (dataRepresentation), which opens on this Mac only.
//   - ML-KEM-768: where the running macOS has SecureEnclave.MLKEM768
//     (macOS 26 and later; the helper checks at run time), that key is
//     in the Secure Enclave too and decapsulation runs there ("se"
//     mode). Elsewhere the ML-KEM seed is sealed at rest to the Secure
//     Enclave P-256 key (ECDH + HKDF + ChaCha20-Poly1305), opened for one
//     decapsulation in this process and zeroed ("wrapped" mode).
//
// No key goes to the Keychain, so the helper needs no keychain
// entitlement or provisioning profile. It is ad-hoc signed (the default
// for a binary built on Apple silicon).
package se

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"

	"github.com/kfet/zulip-seal/device"
	"golang.org/x/crypto/chacha20poly1305"
)

var b64 = base64.RawURLEncoding

// request and response are one helper exchange, one JSON line each way.
type request struct {
	Cmd    string `json:"cmd"`
	Handle string `json:"handle,omitempty"`
	Data   string `json:"data,omitempty"`
}

type response struct {
	OK     bool   `json:"ok"`
	Handle string `json:"handle,omitempty"`
	Data   string `json:"data,omitempty"`
	Public string `json:"public,omitempty"`
	Error  string `json:"error,omitempty"`
}

// Helper runs the helper program at an absolute path.
type Helper struct {
	Path string
}

// Check refuses a helper that is not an absolute path to an executable
// file, or that group or others can write or replace.
func (h Helper) Check() error {
	if !filepath.IsAbs(h.Path) {
		return fmt.Errorf("se: helper path %q must be absolute", h.Path)
	}
	dir, err := os.Stat(filepath.Dir(h.Path))
	if err != nil {
		return fmt.Errorf("se: helper dir: %w", err)
	}
	if dir.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("se: helper dir %s is writable by group or others", filepath.Dir(h.Path))
	}
	st, err := os.Stat(h.Path)
	if err != nil {
		return fmt.Errorf("se: helper: %w", err)
	}
	if st.IsDir() || st.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("se: helper %s is not an executable file", h.Path)
	}
	if st.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("se: helper %s is writable by group or others", h.Path)
	}
	return nil
}

func (h Helper) call(req request) (response, error) {
	if err := h.Check(); err != nil {
		return response{}, err
	}
	in, _ := json.Marshal(req)
	cmd := exec.Command(h.Path)
	cmd.Stdin = bytes.NewReader(append(in, '\n'))
	cmd.Env = []string{"HOME=" + os.Getenv("HOME")}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return response{}, fmt.Errorf("se: helper %s: %w: %s", req.Cmd, err, bytes.TrimSpace(errb.Bytes()))
	}
	var rsp response
	if err := json.Unmarshal(out.Bytes(), &rsp); err != nil {
		return response{}, fmt.Errorf("se: helper %s: bad answer: %w", req.Cmd, err)
	}
	if !rsp.OK {
		return response{}, fmt.Errorf("se: helper %s: %s", req.Cmd, rsp.Error)
	}
	return rsp, nil
}

func (h Helper) bytes(req request) ([]byte, response, error) {
	rsp, err := h.call(req)
	if err != nil {
		return nil, rsp, err
	}
	b, err := b64.DecodeString(rsp.Data)
	if err != nil {
		return nil, rsp, fmt.Errorf("se: helper %s: bad data", req.Cmd)
	}
	return b, rsp, nil
}

// fileJSON is the key file.
type fileJSON struct {
	V        int    `json:"v"`
	ECHandle string `json:"ec_handle"`
	KEMMode  string `json:"kem_mode"`
	// KEMHandle is the Secure Enclave ML-KEM key ("se" mode).
	KEMHandle string `json:"kem_handle,omitempty"`
	// KEMSealed is the ML-KEM seed sealed to the P-256 key ("wrapped"
	// mode): ephemeral point || ChaCha20-Poly1305 ciphertext.
	KEMSealed string `json:"kem_sealed,omitempty"`
	Public    string `json:"public"`
}

// Modes of the ML-KEM key.
const (
	ModeSE      = "se"
	ModeWrapped = "wrapped"
)

const seedInfo = "zulip-seal/se/seed/v1"

func seedKey(z, eph, pub []byte) []byte {
	k, _ := hkdf.Key(sha256.New, append(append(z, eph...), pub...), nil, seedInfo, chacha20poly1305.KeySize)
	return k
}

// Create makes a new key pair with the helper and returns the key file.
// The ML-KEM key goes to the Secure Enclave when the helper reports it
// can; else its seed is sealed to the Secure Enclave P-256 key.
func Create(h Helper) ([]byte, error) {
	ecPub, ec, err := h.bytes(request{Cmd: "create-ec"})
	if err != nil {
		return nil, err
	}
	pubEC, err := ecdh.P256().NewPublicKey(ecPub)
	if err != nil {
		return nil, fmt.Errorf("se: helper P-256 key: %w", err)
	}
	fj := fileJSON{V: 1, ECHandle: ec.Handle}
	var ek *mlkem.EncapsulationKey768
	if kemPub, k, err := h.bytes(request{Cmd: "create-kem"}); err == nil {
		if ek, err = mlkem.NewEncapsulationKey768(kemPub); err != nil {
			return nil, fmt.Errorf("se: helper ML-KEM key: %w", err)
		}
		fj.KEMMode, fj.KEMHandle = ModeSE, k.Handle
	} else {
		seed := make([]byte, mlkem.SeedSize)
		defer clear(seed)
		rand.Read(seed)
		dk, _ := mlkem.NewDecapsulationKey768(seed) // a SeedSize seed cannot fail
		ek = dk.EncapsulationKey()
		eph, _ := ecdh.P256().GenerateKey(rand.Reader)
		z, _ := eph.ECDH(pubEC)
		k := seedKey(z, eph.PublicKey().Bytes(), ecPub)
		aead, _ := chacha20poly1305.New(k)
		clear(k)
		sealed := aead.Seal(eph.PublicKey().Bytes(), make([]byte, chacha20poly1305.NonceSize), seed, nil)
		fj.KEMMode, fj.KEMSealed = ModeWrapped, b64.EncodeToString(sealed)
	}
	fj.Public = device.Public{EC: pubEC, KEM: ek}.String()
	out, _ := json.MarshalIndent(fj, "", "  ")
	return append(out, '\n'), nil
}

// Device is a Secure Enclave device.Device.
type Device struct {
	h   Helper
	pub device.Public
	fj  fileJSON
	mu  sync.Mutex
}

// Load reads a key file made by Create.
func Load(data []byte, h Helper) (*Device, error) {
	var fj fileJSON
	if err := json.Unmarshal(data, &fj); err != nil || fj.V != 1 || fj.ECHandle == "" {
		return nil, errors.New("se: not a Secure Enclave key file")
	}
	pub, err := device.ParsePublic(fj.Public)
	if err != nil {
		return nil, fmt.Errorf("se: key file: %w", err)
	}
	switch {
	case fj.KEMMode == ModeSE && fj.KEMHandle != "":
	case fj.KEMMode == ModeWrapped && fj.KEMSealed != "":
		if _, err := b64.DecodeString(fj.KEMSealed); err != nil {
			return nil, errors.New("se: key file: bad sealed seed")
		}
	default:
		return nil, fmt.Errorf("se: key file: bad ML-KEM mode %q", fj.KEMMode)
	}
	return &Device{h: h, pub: pub, fj: fj}, nil
}

// LoadFile is Load of a file.
func LoadFile(path string, h Helper) (*Device, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Load(data, h)
}

// Public returns the public key.
func (d *Device) Public() device.Public { return d.pub }

// Hardware reports true.
func (d *Device) Hardware() bool { return true }

// Mode is the ML-KEM mode: ModeSE or ModeWrapped.
func (d *Device) Mode() string { return d.fj.KEMMode }

// ECDH runs in the Secure Enclave.
func (d *Device) ECDH(peer *ecdh.PublicKey) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	z, _, err := d.h.bytes(request{Cmd: "ecdh", Handle: d.fj.ECHandle, Data: b64.EncodeToString(peer.Bytes())})
	if err != nil {
		return nil, err
	}
	if len(z) != 32 {
		return nil, errors.New("se: helper ecdh: bad secret size")
	}
	return z, nil
}

// Decapsulate runs in the Secure Enclave ("se" mode), or opens the
// sealed seed with one Secure Enclave ECDH and decapsulates here.
func (d *Device) Decapsulate(ct []byte) ([]byte, error) {
	if d.fj.KEMMode == ModeSE {
		d.mu.Lock()
		defer d.mu.Unlock()
		ss, _, err := d.h.bytes(request{Cmd: "decap", Handle: d.fj.KEMHandle, Data: b64.EncodeToString(ct)})
		if err != nil {
			return nil, err
		}
		if len(ss) != mlkem.SharedKeySize {
			return nil, errors.New("se: helper decap: bad secret size")
		}
		return ss, nil
	}
	sealed, _ := b64.DecodeString(d.fj.KEMSealed) // checked by Load
	if len(sealed) < device.P256PointSize {
		return nil, errors.New("se: sealed seed too short")
	}
	eph, err := ecdh.P256().NewPublicKey(sealed[:device.P256PointSize])
	if err != nil {
		return nil, fmt.Errorf("se: sealed seed: %w", err)
	}
	z, err := d.ECDH(eph)
	if err != nil {
		return nil, err
	}
	k := seedKey(z, sealed[:device.P256PointSize], d.pub.EC.Bytes())
	clear(z)
	aead, _ := chacha20poly1305.New(k)
	clear(k)
	seed, err := aead.Open(nil, make([]byte, chacha20poly1305.NonceSize), sealed[device.P256PointSize:], nil)
	if err != nil {
		return nil, errors.New("se: sealed seed does not open")
	}
	defer clear(seed)
	dk, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		return nil, fmt.Errorf("se: seed: %w", err)
	}
	return dk.Decapsulate(ct)
}
