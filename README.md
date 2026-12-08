# zulip-seal

Sealed Zulip content: a Go library that encrypts message text and topic
names so that a Zulip server stores and routes only ciphertext. It holds
the crypto that `zlite-relay` (`zlite-bridge`, `zlite-edge`) and
`zulip-acp` share; every program that uses it speaks the same wire
format, so a sealed stream can have more than one writer.

Version 0.3 replaced the shared symmetric key and X25519 with a hybrid
post-quantum design in which no long-lived private key is loaded into a
process. It is not compatible with 0.2 or older.

## Packages

| Package | What it does |
|---|---|
| `device` | A party's key pair: P-256 + ML-KEM-768. The `Device` interface does the private-key operations; `File` is the insecure file backend |
| `tpm` | Linux TPM 2.0 backend: P-256 ECDH in the TPM; ML-KEM seed sealed by the TPM (pure Go, `/dev/tpmrm0`) |
| `se` | macOS Secure Enclave backend, through the helper `zulip-seal-se` (Swift, `se/helper/main.swift`) |
| `kem` | Hybrid KEM wrap/unwrap of a short secret to one or more devices |
| `envelope` | Stream descriptors, sender-key bundles, `zb2.` message envelopes, `t.` topic tokens, `zs2.` sealed local state, `Split` |
| `secmem` | Locked memory for keys (Linux `memfd_secret`, macOS `mlock`), `Protect`/`Harden` (no core dumps, no debugger) |
| `topiccache` | Token → topic name map, saved sealed |

## Design

### Keys

- **Device key pair** per party (work relay, work bridge, home edge):
  P-256 and ML-KEM-768. Public form: `zpk1.` + base64url(P-256 point (65)
  ‖ ML-KEM encapsulation key (1184)). The private halves stay behind
  `device.Device`.
- **Stream descriptor** per stream and epoch, made once and passed out of
  band (never through the Zulip server). It lists the recipients' public
  keys and wraps a fresh 32-byte topic key `Ktopic` to each of them.
- **Sender key (SEK)** per sender process, stream and epoch: 32 random
  bytes, in memory only. Before its first message the sender posts a
  **key bundle** — the SEK wrapped to every recipient — in the stream's
  keys topic. A reader opens a bundle once and keeps the SEK in memory.
- **Epoch**: a new descriptor. Make one when the recipient set changes
  (mandatory) and on a schedule. Old descriptors stay loaded to read
  history.

### Hybrid KEM (package `kem`)

Per recipient: an ephemeral P-256 ECDH (ctX = ephemeral point, pkX =
recipient point) and an ML-KEM-768 encapsulation (ctM, pkM). The key
that seals the secret is

```
ikm = ssM || ssX || ctX || pkX || ctM || pkM
kek = HKDF-SHA256(salt = "zulip-seal/kem/v1", ikm, info = rid || info)
```

and the secret is sealed with ChaCha20-Poly1305 under `kek` (single use,
zero nonce, AAD = rid). This is an X-Wing-style combiner, not X-Wing (it
uses HKDF-SHA256 and P-256, so it does not interoperate with X-Wing). The
wrap holds while either P-256 or ML-KEM-768 holds. The recipient id rid
is `HKDF-SHA256(pk, info = "zulip-seal/rid/v1")[:8]`.

### Wire forms

```
message:  zb2.<epoch>.<b64(sekid(8) || nonce(24) || XChaCha20-Poly1305 ciphertext)>
bundle:   zkb2.<epoch>.<b64(sekid(8) || owner rid(8) || kem wrap of SEK)>
topic:    t.<b64(HMAC-SHA256(Ktopic, name)[:16])>
keys:     the topic of name "\x00zulip-seal/keys" (no human can type it)
state:    zs2.<b64(kem wrap of a data key || nonce || ciphertext)>      (local only)
```

Message AAD = `"zb2" || epoch || stream id || sender id || topic token ||
sekid || recipients hash`. The payload is JSON `{"t": topic, "c":
content, "o": origin, "s": sender name}`, at most 7000 bytes.

`envelope/testdata/golden` pins these bytes. A change there breaks every
deployed peer and needs a new version prefix.

## Threat model

**Protected against**

- The Zulip server and its operator (the "home" server): they store and
  route ciphertext, topic tokens, key bundles and metadata only.
- **Harvest now, decrypt later.** Every key that crosses the server (the
  bundles) is wrapped with the hybrid KEM. A future quantum computer that
  breaks P-256 still has to break ML-KEM-768 to open a recorded bundle.
  Message bodies use 256-bit symmetric keys (XChaCha20-Poly1305), which
  Grover's algorithm does not bring within reach.
- **Theft of a party's disk.** No file holds a usable private key: the
  key files hold TPM- or Secure-Enclave-bound blobs that open on that
  machine only. (Except the insecure `File` backend.)

**What is in the process memory** (a root user or a debugger on that
host can read it while the process runs):

- the topic keys of the loaded epochs, the process's own sender keys and
  the sender keys it opened (32 bytes each; in locked memory with
  `secmem`);
- message plaintext while it is handled;
- for one decapsulation at a time: the TPM backend's ML-KEM seed (unsealed
  by the TPM, zeroed after), the Secure Enclave backend's ML-KEM seed in
  "wrapped" mode (pre-macOS 26). In "se" mode (macOS 26+) the ML-KEM key
  never leaves the Secure Enclave. The P-256 private key never leaves the
  TPM or Secure Enclave.

**Not protected against**

- **Forgery inside an epoch.** Messages are not signed. Any recipient can
  make a message (or a bundle) that the others accept, and so can anybody
  who learns all recipients' public keys. The owner id in a bundle is a
  label, not a proof: `Open` does not check it. Keep the public keys and the
  descriptor off the Zulip server. Signatures (ML-DSA, with or without a
  classical twin) are future work; a later version prefix will add them.
- Metadata: who posts when, message sizes, topic equality (tokens), the
  number of sender keys.
- A compromised party (it holds the plaintext), and root on a party's host
  while the process runs.
- No forward secrecy inside an epoch: a party's device opens every bundle
  of the epoch. Rotate epochs.

## Backends

- **`tpm` (Linux).** Needs `/dev/tpmrm0` (group `tss`) and an owner
  hierarchy with no password. Key creation and one hybrid unwrap took
  about 2 s on a laptop TPM; a reader does one unwrap per bundle, not per
  message.
- **`se` (macOS).** Needs the helper `zulip-seal-se` at an absolute path
  that only its owner can write (the releases carry a universal binary and
  its SHA-256). No Keychain item is made, so no entitlement or
  provisioning profile is needed. The keys are
  `AfterFirstUnlockThisDeviceOnly` with no user presence, so a launchd
  service can use them. SecureEnclave.MLKEM768 is used when the running
  macOS has it (26 and later, checked at run time); else the ML-KEM seed
  is sealed to the Secure Enclave P-256 key. The helper is built and run
  in CI, but CI runners have no Secure Enclave: test it on your Mac.
- **`File`.** Both private keys in a plain file. Insecure; for tests and
  for an operator who says so.

## Build

`make all`: fmt, tidy, vet (linux and darwin), race tests with a 100%
coverage gate (the TPM backend is tested against the go-tpm simulator;
`ZULIP_SEAL_TPM=/dev/tpmrm0 go test ./tpm` tests a real TPM), cross
builds, license check, no-leak check. CI also builds the Swift helper.

## Licence

MIT.
