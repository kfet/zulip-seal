// Package envelope seals and opens mirrored message content.
//
// Wire form of sealed content on the home server:
//
//	zb1.<epoch>.<base64url(nonce || ciphertext)>
//
// The cipher is XChaCha20-Poly1305 with a random 24-byte nonce. Per-stream,
// per-epoch keys come from HKDF-SHA256 over a 32-byte master key. Topic names
// become tokens "t." + base64url(HMAC-SHA256(Ktopic, name)[:16]), so they fit
// the 60-character Zulip topic limit; the real name is sealed inside each
// envelope.
package envelope

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// Version is the envelope format version, part of the prefix and the AAD.
const Version = "zb1"

// KeySize is the size of a master key in bytes.
const KeySize = 32

// MaxPlaintext is the largest payload (JSON) that one envelope carries. The
// sealed form stays under the Zulip 10000-byte message limit.
const MaxPlaintext = 7000

var (
	// ErrNoKey means the envelope names an epoch that the keyring lacks.
	ErrNoKey = errors.New("envelope: no key for epoch")
	// ErrMalformed means the content is not a well-formed envelope.
	ErrMalformed = errors.New("envelope: malformed")
	// ErrAuth means authentication failed (wrong key, AAD or tampering).
	ErrAuth = errors.New("envelope: authentication failed")
)

var b64 = base64.RawURLEncoding

// envRe finds an envelope inside content, raw or wrapped in HTML.
var envRe = regexp.MustCompile(`zb1\.([0-9]{1,9})\.([A-Za-z0-9_-]{40,})`)

// tokenRe matches a whole topic token.
var tokenRe = regexp.MustCompile(`^t\.[A-Za-z0-9_-]{22}$`)

// IsToken reports whether s has the form of a topic token.
func IsToken(s string) bool { return tokenRe.MatchString(s) }

// Find returns the first envelope string in content, or "".
func Find(content string) string { return envRe.FindString(content) }

// Payload is the sealed plaintext.
type Payload struct {
	Topic   string `json:"t"`
	Content string `json:"c"`
	// Origin identifies the source message ("w:<id>" on work); empty for
	// messages that start on home.
	Origin string `json:"o,omitempty"`
	// Sender is the display name of the work-side author, so home shows who
	// wrote a mirrored message.
	Sender string `json:"s,omitempty"`
}

// Context binds an envelope to its place on the home server.
type Context struct {
	StreamID int64
	SenderID int64
}

// Keyring holds master keys by epoch. The highest epoch seals.
type Keyring struct {
	masters map[uint32][]byte
	current uint32
	rand    io.Reader
}

// NewKeyring returns a keyring over masters. Each key must be KeySize bytes.
// The caller keeps ownership of the slices (they may live in locked memory).
func NewKeyring(masters map[uint32][]byte) (*Keyring, error) {
	if len(masters) == 0 {
		return nil, errors.New("envelope: empty keyring")
	}
	k := &Keyring{masters: masters, rand: rand.Reader}
	first := true
	for e, m := range masters {
		if len(m) != KeySize {
			return nil, fmt.Errorf("envelope: epoch %d: key is %d bytes, want %d", e, len(m), KeySize)
		}
		if first || e > k.current {
			k.current, first = e, false
		}
	}
	return k, nil
}

// Current returns the sealing epoch.
func (k *Keyring) Current() uint32 { return k.current }

// Epochs returns every epoch in the keyring.
func (k *Keyring) Epochs() []uint32 {
	out := make([]uint32, 0, len(k.masters))
	for e := range k.masters {
		out = append(out, e)
	}
	return out
}

func (k *Keyring) derive(epoch uint32, streamID int64, label string) ([]byte, error) {
	m, ok := k.masters[epoch]
	if !ok {
		return nil, ErrNoKey
	}
	info := fmt.Sprintf("%s/%s/stream=%d/epoch=%d", Version, label, streamID, epoch)
	out := make([]byte, 32)
	r := hkdf.New(sha256.New, m, nil, []byte(info))
	mustRead(r, out)
	return out, nil
}

// Token returns the topic token for name at the given epoch.
func (k *Keyring) Token(epoch uint32, streamID int64, name string) (string, error) {
	kt, err := k.derive(epoch, streamID, "topic")
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, kt)
	mac.Write([]byte(name))
	return "t." + b64.EncodeToString(mac.Sum(nil)[:16]), nil
}

func aad(epoch uint32, c Context, token string) []byte {
	var b []byte
	b = append(b, Version...)
	b = binary.BigEndian.AppendUint32(b, epoch)
	b = binary.BigEndian.AppendUint64(b, uint64(c.StreamID))
	b = binary.BigEndian.AppendUint64(b, uint64(c.SenderID))
	b = append(b, token...)
	return b
}

// Seal encrypts p at the current epoch. It returns the topic token and the
// sealed content.
func (k *Keyring) Seal(c Context, p Payload) (token, sealed string, err error) {
	pt, _ := json.Marshal(p)
	if len(pt) > MaxPlaintext {
		return "", "", fmt.Errorf("envelope: payload %d bytes exceeds %d", len(pt), MaxPlaintext)
	}
	e := k.current
	token, _ = k.Token(e, c.StreamID, p.Topic)
	km, _ := k.derive(e, c.StreamID, "msg")
	aead := mustAEAD(km)
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	mustRead(k.rand, nonce)
	ct := aead.Seal(nonce, nonce, pt, aad(e, c, token))
	return token, Version + "." + strconv.FormatUint(uint64(e), 10) + "." + b64.EncodeToString(ct), nil
}

// Open finds the envelope in content, checks it against c and token, and
// returns the payload.
func (k *Keyring) Open(c Context, token, content string) (Payload, error) {
	var p Payload
	m := envRe.FindStringSubmatch(content)
	if m == nil {
		return p, ErrMalformed
	}
	e64, _ := strconv.ParseUint(m[1], 10, 32)
	e := uint32(e64)
	raw, err := b64.DecodeString(m[2])
	if err != nil || len(raw) < chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead {
		return p, ErrMalformed
	}
	km, err := k.derive(e, c.StreamID, "msg")
	if err != nil {
		return p, err
	}
	aead := mustAEAD(km)
	n := chacha20poly1305.NonceSizeX
	pt, err := aead.Open(nil, raw[:n], raw[n:], aad(e, c, token))
	if err != nil {
		return p, ErrAuth
	}
	if err := json.Unmarshal(pt, &p); err != nil {
		return p, ErrMalformed
	}
	// The token must be the one for the sealed name, so home cannot move a
	// message under a name it did not have.
	if want, _ := k.Token(e, c.StreamID, p.Topic); want != token {
		return p, ErrAuth
	}
	return p, nil
}

// Split cuts content into parts whose payloads (with topic, origin and
// sender) fit MaxPlaintext. It cuts at line ends when it can, and never inside
// a UTF-8 sequence.
func Split(p Payload) []Payload {
	base, _ := json.Marshal(Payload{Topic: p.Topic, Origin: p.Origin, Sender: p.Sender})
	room := MaxPlaintext - len(base)
	if room < utf8.UTFMax*6 {
		// The metadata alone leaves no room; Seal reports the error.
		return []Payload{p}
	}
	var out []Payload
	rest := p.Content
	for !fits(p, rest) {
		// Start from the room left and shrink until the JSON-escaped part
		// fits. Escaping grows a byte to at most 6, so this ends.
		n := room
		cut := cutPoint(rest, n)
		for !fits(p, rest[:cut]) {
			n = n * 3 / 4
			cut = cutPoint(rest, n)
		}
		q := p
		q.Content = rest[:cut]
		out = append(out, q)
		rest = rest[cut:]
	}
	q := p
	q.Content = rest
	return append(out, q)
}

func fits(p Payload, content string) bool {
	p.Content = content
	b, _ := json.Marshal(p)
	return len(b) <= MaxPlaintext
}

// cutPoint returns where to cut s so the first part is at most budget bytes:
// after a newline in the second half of the budget, else at a rune start.
// budget is at least utf8.UTFMax.
func cutPoint(s string, budget int) int {
	if budget >= len(s) {
		return len(s)
	}
	if i := strings.LastIndexByte(s[:budget], '\n'); i > budget/2 {
		return i + 1
	}
	cut := budget
	for !utf8.RuneStart(s[cut]) {
		cut--
	}
	return cut
}

// statePrefix marks sealed local state (caches, id maps). It never appears
// on the home server.
const statePrefix = "zs1."

// SealState encrypts local state at the current epoch. The size is not
// capped.
func (k *Keyring) SealState(label string, data []byte) string {
	e := k.current
	key, _ := k.derive(e, 0, "state/"+label)
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	mustRead(k.rand, nonce)
	ct := mustAEAD(key).Seal(nonce, nonce, data, []byte(label))
	return statePrefix + strconv.FormatUint(uint64(e), 10) + "." + b64.EncodeToString(ct)
}

// OpenState decrypts the output of SealState.
func (k *Keyring) OpenState(label, sealed string) ([]byte, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(sealed), statePrefix)
	es, body, ok2 := strings.Cut(rest, ".")
	e, err := strconv.ParseUint(es, 10, 32)
	if !ok || !ok2 || err != nil {
		return nil, ErrMalformed
	}
	raw, err := b64.DecodeString(body)
	if err != nil || len(raw) < chacha20poly1305.NonceSizeX {
		return nil, ErrMalformed
	}
	key, err := k.derive(uint32(e), 0, "state/"+label)
	if err != nil {
		return nil, err
	}
	n := chacha20poly1305.NonceSizeX
	pt, err := mustAEAD(key).Open(nil, raw[:n], raw[n:], []byte(label))
	if err != nil {
		return nil, ErrAuth
	}
	return pt, nil
}
