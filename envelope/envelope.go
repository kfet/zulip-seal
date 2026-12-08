// Package envelope seals and opens message content of a sealed stream.
//
// Keys (see DESIGN in the README):
//
//   - Every party has a device key pair (package device): P-256 and
//     ML-KEM-768, the private halves in hardware.
//   - A stream descriptor, made once per epoch and passed out of band,
//     wraps the epoch's topic key Ktopic to every recipient (package kem).
//     Topic tokens are "t." + base64url(HMAC-SHA256(Ktopic, name)[:16]),
//     so every writer makes the same token for a name.
//   - Every sender makes a random sender key (SEK) per stream and epoch,
//     in memory only, and posts a key bundle — the SEK wrapped to every
//     recipient — in the stream's keys topic before its first message.
//     A reader opens a bundle once (one device operation) and keeps the
//     SEK in memory.
//
// Wire forms on the server:
//
//	message: zb2.<epoch>.<base64url(sekid(8) || nonce(24) || ciphertext)>
//	bundle:  zkb2.<epoch>.<base64url(sekid(8) || owner(8) || kem wrap)>
//	state:   zs2.<base64url(kem wrap || nonce(24) || ciphertext)>   (local only)
//
// The message cipher is XChaCha20-Poly1305 under the SEK with AAD =
// "zb2" || epoch || stream id || sender id || topic token || sekid ||
// recipients hash.
package envelope

import (
	"bytes"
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
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/kfet/zulip-seal/device"
	"github.com/kfet/zulip-seal/kem"
	"golang.org/x/crypto/chacha20poly1305"
)

// Version is the message format version, part of the prefix and the AAD.
const Version = "zb2"

// BundleVersion prefixes a key bundle.
const BundleVersion = "zkb2"

// KeySize is the size of a topic key and of a sender key.
const KeySize = 32

// MaxPlaintext is the largest payload (JSON) that one envelope carries.
// The sealed form stays under the Zulip 10000-character message limit.
const MaxPlaintext = 7000

const sekIDSize = 8

var (
	// ErrNoKey means no descriptor of this stream and epoch is loaded.
	ErrNoKey = errors.New("envelope: no descriptor for this stream and epoch")
	// ErrMalformed means the content is not a well-formed envelope.
	ErrMalformed = errors.New("envelope: malformed")
	// ErrAuth means authentication failed (wrong key, AAD or tampering).
	ErrAuth = errors.New("envelope: authentication failed")
)

// NeedBundleError means the message is sealed with a sender key whose
// bundle this ring has not opened. Read the keys topic of the stream
// and epoch (Ring.KeysToken), pass every message there to
// Ring.AddBundle, and try again once.
type NeedBundleError struct {
	StreamID int64
	Epoch    uint32
}

func (e *NeedBundleError) Error() string {
	return fmt.Sprintf("envelope: sender key unknown in stream %d epoch %d: read the keys topic", e.StreamID, e.Epoch)
}

var b64 = base64.RawURLEncoding

var (
	envRe    = regexp.MustCompile(`zb2\.([0-9]{1,9})\.([A-Za-z0-9_-]{40,})`)
	bundleRe = regexp.MustCompile(`^zkb2\.([0-9]{1,9})\.([A-Za-z0-9_-]+)$`)
	tokenRe  = regexp.MustCompile(`^t\.[A-Za-z0-9_-]{22}$`)
)

// IsToken reports whether s has the form of a topic token.
func IsToken(s string) bool { return tokenRe.MatchString(s) }

// Find returns the first message envelope in content, or "".
func Find(content string) string { return envRe.FindString(content) }

// IsBundle reports whether content is a key bundle.
func IsBundle(content string) bool { return bundleRe.MatchString(strings.TrimSpace(content)) }

// Payload is the sealed plaintext.
type Payload struct {
	Topic   string `json:"t"`
	Content string `json:"c"`
	// Origin identifies the source message ("w:<id>" on work); empty for
	// messages that start on home.
	Origin string `json:"o,omitempty"`
	// Sender is the display name of a mirrored message's author.
	Sender string `json:"s,omitempty"`
}

// Context binds an envelope to its place on the server.
type Context struct {
	StreamID int64
	SenderID int64
}

type epochKey struct {
	stream int64
	epoch  uint32
}

// sekKey names a sender key. The id alone is not enough: a bundle for
// one stream must not shadow a key of another.
type sekKey struct {
	at epochKey
	id string
}

type epoch struct {
	ktopic []byte
	rhash  []byte
	recips []device.Public
}

type sek struct {
	id    string
	key   []byte
	at    epochKey
	owner []byte
}

// Ring holds what one party needs to seal and open: its device, the
// topic keys of the loaded descriptors, its own sender keys and the
// sender keys it opened. It is safe for concurrent use.
type Ring struct {
	dev   device.Device
	alloc device.Alloc
	rand  io.Reader

	mu      sync.Mutex
	epochs  map[epochKey]*epoch
	current map[int64]uint32
	own     map[epochKey]*sek
	posted  map[epochKey]bool
	seks    map[sekKey]*sek
	foreign map[sekKey]bool // bundles that are not for this device
	frees   []func()
}

// NewRing returns an empty ring over dev. Keys go to regions from alloc
// (device.HeapAlloc when nil).
func NewRing(dev device.Device, alloc device.Alloc) *Ring {
	if alloc == nil {
		alloc = device.HeapAlloc
	}
	return &Ring{dev: dev, alloc: alloc, rand: rand.Reader,
		epochs: map[epochKey]*epoch{}, current: map[int64]uint32{}, own: map[epochKey]*sek{},
		posted: map[epochKey]bool{}, seks: map[sekKey]*sek{}, foreign: map[sekKey]bool{}}
}

// Device returns the ring's device.
func (r *Ring) Device() device.Device { return r.dev }

// Close zeroes every key the ring holds.
func (r *Ring) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, f := range r.frees {
		f()
	}
	r.frees = nil
}

// keep copies b into a region from alloc and zeroes b.
func (r *Ring) keep(b []byte) ([]byte, error) {
	defer clear(b)
	buf, free, err := r.alloc(len(b))
	if err != nil {
		return nil, err
	}
	copy(buf, b)
	r.frees = append(r.frees, free)
	return buf, nil
}

func u32(e uint32) []byte { return binary.BigEndian.AppendUint32(nil, e) }
func u64(v int64) []byte  { return binary.BigEndian.AppendUint64(nil, uint64(v)) }

// RecipientsHash binds a recipient set: SHA-256 of a label and the
// sorted public keys.
func RecipientsHash(recips []device.Public) []byte {
	keys := make([][]byte, len(recips))
	for i, p := range recips {
		keys[i] = p.Bytes()
	}
	slices.SortFunc(keys, bytes.Compare)
	h := sha256.New()
	h.Write([]byte("zulip-seal/recipients/v1"))
	for _, k := range keys {
		h.Write(k)
	}
	return h.Sum(nil)
}

func descriptorInfo(stream int64, e uint32, rhash []byte) []byte {
	return bytes.Join([][]byte{[]byte("zulip-seal/descriptor/v1"), u64(stream), u32(e), rhash}, nil)
}

func bundleInfo(stream int64, e uint32, rhash, sekid, owner []byte) []byte {
	return bytes.Join([][]byte{[]byte("zulip-seal/bundle/v1"), u64(stream), u32(e), rhash, sekid, owner}, nil)
}

// descriptorJSON is the out-of-band stream descriptor.
type descriptorJSON struct {
	V          int      `json:"v"`
	Stream     int64    `json:"stream"`
	Epoch      uint32   `json:"epoch"`
	Recipients []string `json:"recipients"`
	Key        string   `json:"key"`
}

// NewDescriptor makes the descriptor of (stream, epoch): a fresh topic
// key wrapped to every recipient. The topic key is not returned; the
// maker opens the descriptor like everybody else.
func NewDescriptor(streamID int64, e uint32, recipients []device.Public) ([]byte, error) {
	if streamID <= 0 {
		return nil, fmt.Errorf("envelope: bad stream id %d", streamID)
	}
	for i, p := range recipients {
		for _, q := range recipients[:i] {
			if p.Equal(q) {
				return nil, errors.New("envelope: a recipient appears twice")
			}
		}
	}
	kt := make([]byte, KeySize)
	defer clear(kt)
	mustRead(rand.Reader, kt)
	wrap, err := kem.Wrap(recipients, descriptorInfo(streamID, e, RecipientsHash(recipients)), kt)
	if err != nil {
		return nil, err
	}
	d := descriptorJSON{V: 1, Stream: streamID, Epoch: e, Key: b64.EncodeToString(wrap)}
	for _, p := range recipients {
		d.Recipients = append(d.Recipients, p.String())
	}
	out, _ := json.MarshalIndent(d, "", "  ")
	return append(out, '\n'), nil
}

// AddDescriptor opens a descriptor with the ring's device (one ECDH and
// one decapsulation) and loads its epoch. The newest epoch of a stream
// seals.
func (r *Ring) AddDescriptor(data []byte) error {
	var d descriptorJSON
	if err := json.Unmarshal(data, &d); err != nil || d.V != 1 || d.Stream <= 0 {
		return fmt.Errorf("envelope: descriptor: %w", errors.Join(ErrMalformed, err))
	}
	if len(d.Recipients) == 0 || len(d.Recipients) > 255 {
		return fmt.Errorf("envelope: descriptor has %d recipients, want 1 to 255: %w", len(d.Recipients), ErrMalformed)
	}
	recips := make([]device.Public, len(d.Recipients))
	for i, s := range d.Recipients {
		p, err := device.ParsePublic(s)
		if err != nil {
			return fmt.Errorf("envelope: descriptor recipient %d: %w", i, err)
		}
		recips[i] = p
	}
	wrap, err := b64.DecodeString(d.Key)
	if err != nil {
		return fmt.Errorf("envelope: descriptor key: %w", ErrMalformed)
	}
	rhash := RecipientsHash(recips)
	kt, err := kem.Unwrap(r.dev, descriptorInfo(d.Stream, d.Epoch, rhash), wrap)
	if err != nil {
		return fmt.Errorf("envelope: descriptor of stream %d epoch %d: %w", d.Stream, d.Epoch, err)
	}
	if len(kt) != KeySize {
		clear(kt)
		return fmt.Errorf("envelope: descriptor key: %w", ErrMalformed)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	at := epochKey{d.Stream, d.Epoch}
	if _, dup := r.epochs[at]; dup {
		clear(kt)
		return fmt.Errorf("envelope: stream %d epoch %d is loaded twice", d.Stream, d.Epoch)
	}
	kept, err := r.keep(kt)
	if err != nil {
		return err
	}
	r.epochs[at] = &epoch{ktopic: kept, rhash: rhash, recips: recips}
	if cur, ok := r.current[d.Stream]; !ok || d.Epoch > cur {
		r.current[d.Stream] = d.Epoch
	}
	return nil
}

// Streams returns the stream ids that have a descriptor.
func (r *Ring) Streams() []int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]int64, 0, len(r.current))
	for s := range r.current {
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

// Current returns the sealing epoch of a stream.
func (r *Ring) Current(streamID int64) (uint32, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.current[streamID]
	return e, ok
}

// Epochs returns the loaded epochs of a stream, oldest first.
func (r *Ring) Epochs(streamID int64) []uint32 {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []uint32
	for k := range r.epochs {
		if k.stream == streamID {
			out = append(out, k.epoch)
		}
	}
	slices.Sort(out)
	return out
}

func (r *Ring) epoch(streamID int64, e uint32) (*epoch, error) {
	ep, ok := r.epochs[epochKey{streamID, e}]
	if !ok {
		return nil, ErrNoKey
	}
	return ep, nil
}

func tokenOf(kt []byte, name string) string {
	mac := hmac.New(sha256.New, kt)
	mac.Write([]byte(name))
	return "t." + b64.EncodeToString(mac.Sum(nil)[:16])
}

// Token returns the topic token for name at an epoch.
func (r *Ring) Token(streamID int64, e uint32, name string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ep, err := r.epoch(streamID, e)
	if err != nil {
		return "", err
	}
	return tokenOf(ep.ktopic, name), nil
}

// keysName is the topic name of the keys topic. It cannot be typed as a
// topic name (it starts with a NUL), so no human topic collides with it.
const keysName = "\x00zulip-seal/keys"

// KeysToken returns the token of the keys topic of (stream, epoch).
func (r *Ring) KeysToken(streamID int64, e uint32) (string, error) {
	return r.Token(streamID, e, keysName)
}

// IsKeysToken reports whether token is the keys topic of any loaded
// epoch of the stream. A proxy hides that topic from clients.
func (r *Ring) IsKeysToken(streamID int64, token string) bool {
	for _, e := range r.Epochs(streamID) {
		if t, _ := r.KeysToken(streamID, e); t == token {
			return true
		}
	}
	return false
}

// ownSEK returns this ring's sender key for the stream's current epoch,
// making it on first use.
func (r *Ring) ownSEK(streamID int64) (*sek, *epoch, error) {
	e, ok := r.current[streamID]
	if !ok {
		return nil, nil, ErrNoKey
	}
	at := epochKey{streamID, e}
	ep := r.epochs[at]
	if s, ok := r.own[at]; ok {
		return s, ep, nil
	}
	raw := make([]byte, KeySize+sekIDSize)
	mustRead(r.rand, raw)
	key, err := r.keep(raw[:KeySize])
	if err != nil {
		return nil, nil, err
	}
	id := string(raw[KeySize:])
	s := &sek{id: id, key: key, at: at, owner: r.dev.Public().ID()}
	r.own[at] = s
	r.seks[sekKey{at, id}] = s
	return s, ep, nil
}

// Pending returns the key bundle of this ring's sender key for the
// stream when it has not been confirmed as posted: the caller posts
// content to topic token in the stream, then calls Confirm. A message
// sealed before its bundle is posted cannot be opened by anybody else.
func (r *Ring) Pending(streamID int64) (token, content string, ok bool, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ep, err := r.ownSEK(streamID)
	if err != nil {
		return "", "", false, err
	}
	if r.posted[s.at] {
		return "", "", false, nil
	}
	id := []byte(s.id)
	wrap := mustWrap(ep.recips, bundleInfo(streamID, s.at.epoch, ep.rhash, id, s.owner), s.key)
	body := bytes.Join([][]byte{id, s.owner, wrap}, nil)
	content = BundleVersion + "." + strconv.FormatUint(uint64(s.at.epoch), 10) + "." + b64.EncodeToString(body)
	return tokenOf(ep.ktopic, keysName), content, true, nil
}

// Confirm records that the bundle of the stream's current sender key is
// posted.
func (r *Ring) Confirm(streamID int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e, ok := r.current[streamID]; ok {
		r.posted[epochKey{streamID, e}] = true
	}
}

// AddBundle opens a key bundle of the stream (one device operation per
// new bundle) and keeps its sender key. A bundle that is not for this
// device is remembered and skipped. It returns nil for a bundle already
// known.
func (r *Ring) AddBundle(streamID int64, content string) error {
	m := bundleRe.FindStringSubmatch(strings.TrimSpace(content))
	if m == nil {
		return ErrMalformed
	}
	e64, _ := strconv.ParseUint(m[1], 10, 32)
	e := uint32(e64)
	body, err := b64.DecodeString(m[2])
	if err != nil || len(body) < sekIDSize+device.IDSize+1 {
		return ErrMalformed
	}
	id := body[:sekIDSize]
	owner := body[sekIDSize : sekIDSize+device.IDSize]
	wrap := body[sekIDSize+device.IDSize:]
	r.mu.Lock()
	defer r.mu.Unlock()
	ep, err := r.epoch(streamID, e)
	if err != nil {
		return err
	}
	sk := sekKey{epochKey{streamID, e}, string(id)}
	if _, ok := r.seks[sk]; ok || r.foreign[sk] {
		return nil
	}
	key, err := kem.Unwrap(r.dev, bundleInfo(streamID, e, ep.rhash, id, owner), wrap)
	if errors.Is(err, kem.ErrNotForUs) {
		r.foreign[sk] = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("envelope: bundle: %w", err)
	}
	if len(key) != KeySize {
		clear(key)
		return ErrMalformed
	}
	kept, err := r.keep(key)
	if err != nil {
		return err
	}
	r.seks[sk] = &sek{id: string(id), key: kept, at: sk.at, owner: bytes.Clone(owner)}
	return nil
}

func aad(e uint32, c Context, token string, sekid, rhash []byte) []byte {
	return bytes.Join([][]byte{[]byte(Version), u32(e), u64(c.StreamID), u64(c.SenderID), []byte(token), sekid, rhash}, nil)
}

// Seal encrypts p with this ring's sender key for the stream's current
// epoch. It returns the topic token and the sealed content. Post the
// Pending bundle first.
func (r *Ring) Seal(c Context, p Payload) (token, sealed string, err error) {
	pt, _ := json.Marshal(p)
	defer clear(pt)
	if len(pt) > MaxPlaintext {
		return "", "", fmt.Errorf("envelope: payload %d bytes exceeds %d", len(pt), MaxPlaintext)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ep, err := r.ownSEK(c.StreamID)
	if err != nil {
		return "", "", err
	}
	id := []byte(s.id)
	token = tokenOf(ep.ktopic, p.Topic)
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	mustRead(r.rand, nonce)
	body := append(append([]byte{}, id...), nonce...)
	body = mustAEAD(s.key).Seal(body, nonce, pt, aad(s.at.epoch, c, token, id, ep.rhash))
	return token, Version + "." + strconv.FormatUint(uint64(s.at.epoch), 10) + "." + b64.EncodeToString(body), nil
}

// Open finds the envelope in content, checks it against c and token, and
// returns the payload. It returns a *NeedBundleError when the sender key
// is not known yet.
func (r *Ring) Open(c Context, token, content string) (Payload, error) {
	var p Payload
	m := envRe.FindStringSubmatch(content)
	if m == nil {
		return p, ErrMalformed
	}
	e64, _ := strconv.ParseUint(m[1], 10, 32)
	e := uint32(e64)
	raw, err := b64.DecodeString(m[2])
	if err != nil || len(raw) < sekIDSize+chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead {
		return p, ErrMalformed
	}
	id := raw[:sekIDSize]
	nonce := raw[sekIDSize : sekIDSize+chacha20poly1305.NonceSizeX]
	r.mu.Lock()
	ep, err := r.epoch(c.StreamID, e)
	if err != nil {
		r.mu.Unlock()
		return p, err
	}
	s, ok := r.seks[sekKey{epochKey{c.StreamID, e}, string(id)}]
	if !ok {
		r.mu.Unlock()
		return p, &NeedBundleError{StreamID: c.StreamID, Epoch: e}
	}
	pt, err := mustAEAD(s.key).Open(nil, nonce, raw[sekIDSize+chacha20poly1305.NonceSizeX:], aad(e, c, token, id, ep.rhash))
	kt := ep.ktopic
	r.mu.Unlock()
	if err != nil {
		return p, ErrAuth
	}
	defer clear(pt)
	if err := json.Unmarshal(pt, &p); err != nil {
		return Payload{}, ErrMalformed
	}
	// The token must be the one for the sealed name, so the server cannot
	// move a message under a name it did not have.
	if tokenOf(kt, p.Topic) != token {
		return Payload{}, ErrAuth
	}
	return p, nil
}

// Split cuts content into parts whose payloads (with topic, origin and
// sender) fit MaxPlaintext. It cuts at line ends when it can, and never
// inside a UTF-8 sequence.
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

func cutPoint(s string, budget int) int {
	if budget >= len(s) {
		return len(s)
	}
	if i := strings.LastIndexByte(s[:budget], '\n'); i > budget/2 {
		return i + 1
	}
	// Back up to a rune start. Content off the wire can be invalid
	// UTF-8 with no rune start before budget; cut at budget then.
	for cut := budget; cut > 0; cut-- {
		if utf8.RuneStart(s[cut]) {
			return cut
		}
	}
	return budget
}

// statePrefix marks sealed local state (caches, id maps). It never
// appears on the server.
const statePrefix = "zs2."

func stateInfo(label string) []byte { return []byte("zulip-seal/state/v1/" + label) }

// SealState encrypts local state to this ring's own device: a fresh data
// key, wrapped with the KEM, then XChaCha20-Poly1305. The size is not
// capped.
func (r *Ring) SealState(label string, data []byte) string {
	dek := make([]byte, KeySize)
	defer clear(dek)
	mustRead(r.rand, dek)
	wrap := mustWrap([]device.Public{r.dev.Public()}, stateInfo(label), dek)
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	mustRead(r.rand, nonce)
	body := append(wrap, nonce...)
	body = mustAEAD(dek).Seal(body, nonce, data, []byte(label))
	return statePrefix + b64.EncodeToString(body)
}

// stateWrapSize is the size of a one-recipient wrap of a data key.
const stateWrapSize = 1 + kem.StanzaOverhead + KeySize

// OpenState decrypts the output of SealState (one device operation).
func (r *Ring) OpenState(label, sealed string) ([]byte, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(sealed), statePrefix)
	raw, err := b64.DecodeString(rest)
	if !ok || err != nil || len(raw) < stateWrapSize+chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead {
		return nil, ErrMalformed
	}
	dek, err := kem.Unwrap(r.dev, stateInfo(label), raw[:stateWrapSize])
	if err != nil {
		return nil, fmt.Errorf("envelope: state: %w", err)
	}
	defer clear(dek)
	nonce := raw[stateWrapSize : stateWrapSize+chacha20poly1305.NonceSizeX]
	pt, err := mustAEAD(dek).Open(nil, nonce, raw[stateWrapSize+chacha20poly1305.NonceSizeX:], []byte(label))
	if err != nil {
		return nil, ErrAuth
	}
	return pt, nil
}
