// Package keyfile reads and writes master key files.
//
// A key file has one key per line: "<epoch> <base64url 32-byte key>". Blank
// lines and lines that start with '#' are ignored. The newest epoch seals;
// older epochs stay for reading history.
package keyfile

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"strconv"

	"github.com/kfet/zulip-seal/envelope"
)

// Alloc returns a buffer of n bytes and a function that releases it.
type Alloc func(n int) ([]byte, func(), error)

// HeapAlloc allocates ordinary memory. Release zeroes it.
func HeapAlloc(n int) ([]byte, func(), error) {
	b := make([]byte, n)
	return b, func() { clear(b) }, nil
}

var b64 = base64.RawURLEncoding

// Parse decodes data into one region from alloc and returns a keyring over
// it. The caller must call release when done with the keyring. Parse zeroes
// data before it returns.
func Parse(data []byte, alloc Alloc) (k *envelope.Keyring, release func(), err error) {
	defer clear(data)
	type line struct {
		epoch uint32
		key   []byte
	}
	var lines []line
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		f := bytes.Fields(sc.Bytes())
		if len(f) == 0 || f[0][0] == '#' {
			continue
		}
		if len(f) != 2 {
			return nil, nil, fmt.Errorf("keyfile: line %d: want \"<epoch> <key>\"", n)
		}
		e, err := strconv.ParseUint(string(f[0]), 10, 32)
		if err != nil {
			return nil, nil, fmt.Errorf("keyfile: line %d: bad epoch", n)
		}
		lines = append(lines, line{uint32(e), f[1]})
	}
	if len(lines) == 0 {
		return nil, nil, fmt.Errorf("keyfile: no keys")
	}
	buf, free, err := alloc(len(lines) * envelope.KeySize)
	if err != nil {
		return nil, nil, err
	}
	masters := map[uint32][]byte{}
	for i, l := range lines {
		dst := buf[i*envelope.KeySize : (i+1)*envelope.KeySize : (i+1)*envelope.KeySize]
		if b64.DecodedLen(len(l.key)) != envelope.KeySize {
			free()
			return nil, nil, fmt.Errorf("keyfile: epoch %d: key must be %d bytes", l.epoch, envelope.KeySize)
		}
		if _, err := b64.Decode(dst, l.key); err != nil {
			free()
			return nil, nil, fmt.Errorf("keyfile: epoch %d: bad base64", l.epoch)
		}
		if _, dup := masters[l.epoch]; dup {
			free()
			return nil, nil, fmt.Errorf("keyfile: epoch %d appears twice", l.epoch)
		}
		masters[l.epoch] = dst
	}
	k, _ = envelope.NewKeyring(masters)
	return k, free, nil
}

// ReadPrivate reads path and fails when group or others can access it.
func ReadPrivate(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("keyfile: %s: mode %v is too open, want 0600", path, st.Mode().Perm())
	}
	return os.ReadFile(path)
}

// Generate writes a new key line for epoch, from r (crypto/rand when nil).
func Generate(w io.Writer, epoch uint32, r io.Reader) error {
	if r == nil {
		r = rand.Reader
	}
	key := make([]byte, envelope.KeySize)
	defer clear(key)
	if _, err := io.ReadFull(r, key); err != nil {
		return fmt.Errorf("keyfile: random: %w", err)
	}
	_, err := fmt.Fprintf(w, "%d %s\n", epoch, b64.EncodeToString(key))
	return err
}
