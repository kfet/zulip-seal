// Package enroll moves a key file from work to the edge without home ever
// seeing it: the edge makes an age X25519 identity, work wraps the key file to
// its recipient, and the wrapped file travels out of band.
package enroll

import (
	"bytes"
	"fmt"
	"io"
	"strings"

	"filippo.io/age"
	"filippo.io/age/armor"
)

// Identity is a new edge identity: Secret stays on the edge, Recipient goes to
// work.
type Identity struct {
	Secret    string
	Recipient string
}

// NewIdentity makes an X25519 identity.
func NewIdentity() Identity {
	id := mustIdentity()
	return Identity{Secret: id.String(), Recipient: id.Recipient().String()}
}

// Wrap encrypts data to recipient and returns ASCII-armored output.
func Wrap(recipient string, data []byte) ([]byte, error) {
	r, err := age.ParseX25519Recipient(strings.TrimSpace(recipient))
	if err != nil {
		return nil, fmt.Errorf("enroll: recipient: %w", err)
	}
	var out bytes.Buffer
	aw := armor.NewWriter(&out)
	w, _ := age.Encrypt(aw, r) // fails only with zero recipients
	w.Write(data)
	w.Close()
	aw.Close()
	return out.Bytes(), nil
}

// Unwrap decrypts armored data with the identity secret.
func Unwrap(secret string, wrapped []byte) ([]byte, error) {
	id, err := age.ParseX25519Identity(strings.TrimSpace(secret))
	if err != nil {
		return nil, fmt.Errorf("enroll: identity: %w", err)
	}
	r, err := age.Decrypt(armor.NewReader(bytes.NewReader(wrapped)), id)
	if err != nil {
		return nil, fmt.Errorf("enroll: decrypt: %w", err)
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("enroll: decrypt: %w", err)
	}
	return b, nil
}
