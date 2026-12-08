// Package device holds the key pair of one party of a sealed stream: a
// hybrid of a P-256 key (for ECDH) and an ML-KEM-768 key.
//
// The private halves stay behind the Device interface. A hardware
// backend (Secure Enclave, TPM) keeps them in the chip, or keeps them
// sealed by the chip and opens them only for one operation; see the
// sibling packages. The File backend keeps them in a plain file and is
// insecure: it exists for tests and for an operator who says so.
package device

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
)

// PublicPrefix starts the text form of a public key.
const PublicPrefix = "zpk1."

// P256PointSize is the size of an uncompressed P-256 point.
const P256PointSize = 65

// PublicSize is the size of a public key: the P-256 point, then the
// ML-KEM-768 encapsulation key.
const PublicSize = P256PointSize + mlkem.EncapsulationKeySize768

// IDSize is the size of a recipient id.
const IDSize = 8

var b64 = base64.RawURLEncoding

// Public is the public half of a device key pair.
type Public struct {
	EC  *ecdh.PublicKey
	KEM *mlkem.EncapsulationKey768
}

// Bytes is the binary form: P-256 point || ML-KEM encapsulation key.
func (p Public) Bytes() []byte {
	return append(p.EC.Bytes(), p.KEM.Bytes()...)
}

// String is the text form, "zpk1." + base64url(Bytes).
func (p Public) String() string { return PublicPrefix + b64.EncodeToString(p.Bytes()) }

// ID is the recipient id of p: 8 bytes, derived with a label, so it is
// not a bare hash of the key.
func (p Public) ID() []byte {
	id, _ := hkdf.Key(sha256.New, p.Bytes(), nil, "zulip-seal/rid/v1", IDSize)
	return id
}

// Equal reports whether p and q are the same key.
func (p Public) Equal(q Public) bool { return bytes.Equal(p.Bytes(), q.Bytes()) }

// ParsePublic parses the text form.
func ParsePublic(s string) (Public, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), PublicPrefix)
	if !ok {
		return Public{}, fmt.Errorf("device: public key must start with %q", PublicPrefix)
	}
	b, err := b64.DecodeString(rest)
	if err != nil {
		return Public{}, fmt.Errorf("device: public key: %w", err)
	}
	return PublicFromBytes(b)
}

// PublicFromBytes parses the binary form.
func PublicFromBytes(b []byte) (Public, error) {
	if len(b) != PublicSize {
		return Public{}, fmt.Errorf("device: public key is %d bytes, want %d", len(b), PublicSize)
	}
	ec, err := ecdh.P256().NewPublicKey(b[:P256PointSize])
	if err != nil {
		return Public{}, fmt.Errorf("device: P-256 point: %w", err)
	}
	k, err := mlkem.NewEncapsulationKey768(b[P256PointSize:])
	if err != nil {
		return Public{}, fmt.Errorf("device: ML-KEM key: %w", err)
	}
	return Public{EC: ec, KEM: k}, nil
}

// Device does the private-key operations of one key pair.
type Device interface {
	// Public returns the public key.
	Public() Public
	// ECDH returns the P-256 shared secret with peer.
	ECDH(peer *ecdh.PublicKey) ([]byte, error)
	// Decapsulate returns the ML-KEM-768 shared key of ciphertext.
	Decapsulate(ciphertext []byte) ([]byte, error)
	// Hardware reports whether the private keys are kept by hardware.
	// The File backend reports false.
	Hardware() bool
}
