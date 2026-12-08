// Package kem wraps a short secret to one or more device public keys
// with a hybrid KEM: P-256 ECDH and ML-KEM-768, combined so that the
// wrap holds while either of the two holds. This is what makes a sealed
// stream safe against "harvest now, decrypt later" by a future quantum
// computer: breaking P-256 alone opens nothing.
//
// Combiner (X-Wing style, but with HKDF-SHA256 and not interoperable
// with X-Wing):
//
//	ikm = ssM || ssX || ctX || pkX || ctM || pkM
//	prk = HKDF-Extract(salt = "zulip-seal/kem/v1", ikm)
//	kek = HKDF-Expand(prk, info = rid || info, 32)
//
// where ssM, ctM, pkM are the ML-KEM shared key, ciphertext and
// encapsulation key; ssX the P-256 ECDH secret, ctX the ephemeral
// point and pkX the recipient's point; rid the recipient id. The secret
// is sealed with ChaCha20-Poly1305 under kek (single use, zero nonce),
// with rid as associated data.
//
// Wire form of one stanza: rid (8) || ctX (65) || ctM (1088) || sealed.
// A wrap to several recipients is a count byte and the stanzas.
package kem

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"

	"crypto/mlkem"

	"github.com/kfet/zulip-seal/device"
	"golang.org/x/crypto/chacha20poly1305"
)

const salt = "zulip-seal/kem/v1"

// MaxSecret is the largest secret one wrap carries.
const MaxSecret = 256

// StanzaOverhead is the size of a stanza minus its secret.
const StanzaOverhead = device.IDSize + device.P256PointSize + mlkem.CiphertextSize768 + chacha20poly1305.Overhead

var (
	// ErrNotForUs means no stanza names this device.
	ErrNotForUs = errors.New("kem: not wrapped to this device")
	// ErrMalformed means the wrap does not parse.
	ErrMalformed = errors.New("kem: malformed")
	// ErrAuth means a stanza names this device but does not open.
	ErrAuth = errors.New("kem: authentication failed")
)

func kek(rid, info, ssM, ssX, ctX, pkX, ctM, pkM []byte) []byte {
	ikm := bytes.Join([][]byte{ssM, ssX, ctX, pkX, ctM, pkM}, nil)
	defer clear(ikm)
	prk, _ := hkdf.Extract(sha256.New, ikm, []byte(salt))
	defer clear(prk)
	k, _ := hkdf.Expand(sha256.New, prk, string(append(append([]byte{}, rid...), info...)), chacha20poly1305.KeySize)
	return k
}

// Wrap wraps secret to every recipient. info binds the wrap to its use.
func Wrap(recipients []device.Public, info, secret []byte) ([]byte, error) {
	if len(recipients) == 0 || len(recipients) > 255 {
		return nil, fmt.Errorf("kem: %d recipients, want 1 to 255", len(recipients))
	}
	if len(secret) > MaxSecret {
		return nil, fmt.Errorf("kem: secret is %d bytes, over %d", len(secret), MaxSecret)
	}
	out := []byte{byte(len(recipients))}
	for _, r := range recipients {
		eph, _ := ecdh.P256().GenerateKey(rand.Reader) // crypto/rand does not fail
		ssX, _ := eph.ECDH(r.EC)                       // a valid point; cannot fail
		ssM, ctM := r.KEM.Encapsulate()
		rid := r.ID()
		ctX := eph.PublicKey().Bytes()
		k := kek(rid, info, ssM, ssX, ctX, r.EC.Bytes(), ctM, r.KEM.Bytes())
		clear(ssM)
		clear(ssX)
		aead, _ := chacha20poly1305.New(k)
		clear(k)
		out = append(out, rid...)
		out = append(out, ctX...)
		out = append(out, ctM...)
		out = aead.Seal(out, make([]byte, chacha20poly1305.NonceSize), secret, rid)
	}
	return out, nil
}

// Stanzas splits a wrap into its stanzas, each with its secret size.
func Stanzas(wrap []byte) ([][]byte, error) {
	if len(wrap) < 1 || wrap[0] == 0 {
		return nil, ErrMalformed
	}
	n := int(wrap[0])
	rest := wrap[1:]
	if len(rest)%n != 0 {
		return nil, ErrMalformed
	}
	size := len(rest) / n
	if size < StanzaOverhead {
		return nil, ErrMalformed
	}
	out := make([][]byte, n)
	for i := range n {
		out[i] = rest[i*size : (i+1)*size]
	}
	return out, nil
}

// Unwrap finds the stanza for dev and opens it: one ECDH and one ML-KEM
// decapsulation on the device.
func Unwrap(dev device.Device, info, wrap []byte) ([]byte, error) {
	st, err := Stanzas(wrap)
	if err != nil {
		return nil, err
	}
	pub := dev.Public()
	rid := pub.ID()
	for _, s := range st {
		if !bytes.Equal(s[:device.IDSize], rid) {
			continue
		}
		p := device.IDSize
		ctX := s[p : p+device.P256PointSize]
		p += device.P256PointSize
		ctM := s[p : p+mlkem.CiphertextSize768]
		p += mlkem.CiphertextSize768
		eph, err := ecdh.P256().NewPublicKey(ctX)
		if err != nil {
			return nil, ErrMalformed
		}
		ssX, err := dev.ECDH(eph)
		if err != nil {
			return nil, fmt.Errorf("kem: device ECDH: %w", err)
		}
		ssM, err := dev.Decapsulate(ctM)
		if err != nil {
			clear(ssX)
			return nil, fmt.Errorf("kem: device decapsulate: %w", err)
		}
		k := kek(rid, info, ssM, ssX, ctX, pub.EC.Bytes(), ctM, pub.KEM.Bytes())
		clear(ssM)
		clear(ssX)
		aead, _ := chacha20poly1305.New(k)
		clear(k)
		secret, err := aead.Open(nil, make([]byte, chacha20poly1305.NonceSize), s[p:], rid)
		if err != nil {
			return nil, ErrAuth
		}
		return secret, nil
	}
	return nil, ErrNotForUs
}
