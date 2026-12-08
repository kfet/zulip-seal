package device

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"strings"
)

// SecretPrefix starts the text form of a File device's private keys.
const SecretPrefix = "zsk1."

// secretSize is a P-256 scalar (32) and an ML-KEM-768 seed (64).
const secretSize = 32 + mlkem.SeedSize

// Alloc returns a buffer of n bytes and a function that zeroes and
// releases it (for example secmem). HeapAlloc is the plain one.
type Alloc func(n int) ([]byte, func(), error)

// HeapAlloc allocates ordinary memory. Release zeroes it.
func HeapAlloc(n int) ([]byte, func(), error) {
	b := make([]byte, n)
	return b, func() { clear(b) }, nil
}

// File is the INSECURE backend: both private keys come from a plain
// file. The raw secrets stay in the region from Alloc; the expanded
// keys live in the Go heap for as long as the File is open.
type File struct {
	ec      *ecdh.PrivateKey
	kem     *mlkem.DecapsulationKey768
	release func()
}

// GenerateFile writes a new key pair to w as "zsk1." + base64url.
// r is the randomness (crypto/rand when nil).
func GenerateFile(w io.Writer, r io.Reader) error {
	if r == nil {
		r = rand.Reader
	}
	raw := make([]byte, secretSize)
	defer clear(raw)
	for {
		if _, err := io.ReadFull(r, raw); err != nil {
			return fmt.Errorf("device: random: %w", err)
		}
		// A scalar of zero or not below the order is rejected; the
		// chance is about 2^-32, so draw again.
		if _, err := ecdh.P256().NewPrivateKey(raw[:32]); err == nil {
			break
		}
	}
	_, err := fmt.Fprintf(w, "%s%s\n", SecretPrefix, b64.EncodeToString(raw))
	return err
}

// OpenFile reads the private keys from data into a region from alloc.
// It zeroes data. Close releases the region.
func OpenFile(data []byte, alloc Alloc) (*File, error) {
	defer clear(data)
	s := strings.TrimSpace(string(data))
	rest, ok := strings.CutPrefix(s, SecretPrefix)
	if !ok || b64.DecodedLen(len(rest)) != secretSize {
		return nil, fmt.Errorf("device: key file must hold %q and %d base64url bytes", SecretPrefix, secretSize)
	}
	buf, free, err := alloc(secretSize)
	if err != nil {
		return nil, err
	}
	if _, err := b64.Decode(buf, []byte(rest)); err != nil {
		free()
		return nil, fmt.Errorf("device: key file: %w", err)
	}
	ec, err := ecdh.P256().NewPrivateKey(buf[:32])
	if err != nil {
		free()
		return nil, fmt.Errorf("device: P-256 key: %w", err)
	}
	kem, _ := mlkem.NewDecapsulationKey768(buf[32:]) // fails only on a wrong seed size
	return &File{ec: ec, kem: kem, release: free}, nil
}

// ReadPrivate reads path and fails when group or others can access it.
func ReadPrivate(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("device: %s: mode %v is too open, want 0600", path, st.Mode().Perm())
	}
	return os.ReadFile(path)
}

// Public returns the public key.
func (f *File) Public() Public {
	return Public{EC: f.ec.PublicKey(), KEM: f.kem.EncapsulationKey()}
}

// ECDH does P-256 ECDH with peer.
func (f *File) ECDH(peer *ecdh.PublicKey) ([]byte, error) { return f.ec.ECDH(peer) }

// Decapsulate does ML-KEM-768 decapsulation.
func (f *File) Decapsulate(ct []byte) ([]byte, error) { return f.kem.Decapsulate(ct) }

// Hardware reports false: the keys are in a file.
func (f *File) Hardware() bool { return false }

// Close zeroes the raw secrets. The File must not be used after.
func (f *File) Close() { f.release() }
