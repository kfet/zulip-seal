package envelope

import (
	"crypto/cipher"
	"github.com/kfet/zulip-seal/device"
	"github.com/kfet/zulip-seal/kem"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
)

// mustAEAD builds the cipher. NewX fails only on a wrong key size, and every
// key here comes from derive, which always returns 32 bytes.
func mustAEAD(key []byte) cipher.AEAD {
	a, err := chacha20poly1305.NewX(key)
	if err != nil {
		panic(err)
	}
	return a
}

// mustRead fills b. HKDF fails only past 255*32 bytes of output, and
// crypto/rand does not fail on supported platforms; a failure is fatal.
func mustRead(r io.Reader, b []byte) {
	if _, err := io.ReadFull(r, b); err != nil {
		panic(err)
	}
}

// mustWrap wraps a KeySize secret. kem.Wrap fails only on a recipient
// count outside 1..255 or a secret over kem.MaxSecret; the callers pass
// KeySize bytes and one recipient, or the recipients of a descriptor,
// which AddDescriptor keeps within 1..255.
func mustWrap(recips []device.Public, info, secret []byte) []byte {
	w, err := kem.Wrap(recips, info, secret)
	if err != nil {
		panic(err)
	}
	return w
}
