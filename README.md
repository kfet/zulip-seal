# zulip-seal

Sealed Zulip content: a Go library that encrypts message text and topic names
so that a Zulip server stores and routes only ciphertext.

It holds the crypto that `zlite-relay` (`zlite-bridge`, `zlite-edge`) and
`zulip-acp` share. Every program that uses it speaks the same wire format, so
a sealed stream can have more than one writer.

## Packages

| Package | What it does |
|---|---|
| `envelope` | Keyring (master key per epoch, HKDF per stream), `Seal`/`Open` of `zb1.` message envelopes, `t.` topic tokens, `Split` of long text, `zs1.` sealed local state |
| `keyfile` | Key file format (`<epoch> <base64url key>` per line), `Parse` into a given allocator, `Generate`, `ReadPrivate` (mode 0600 check) |
| `secmem` | Key memory in `memfd_secret` pages, `Harden` (no core dumps, no ptrace). Linux: `memfd_secret`; macOS: anonymous memory with `mlock`. `Protect` turns off core dumps (and on macOS denies debugger attach) but keeps a Linux process dumpable; `Harden` also sets `PR_SET_DUMPABLE=0` |
| `enroll` | age X25519 wrap/unwrap of a key file, for enrolment out of band |
| `keysource` | Reads a key file from where it rests: age-encrypted to a hardware plugin identity (age-plugin-se: Secure Enclave on macOS; age-plugin-tpm on Linux), a systemd credential (`systemd-creds --with-key=tpm2`), or — insecure — a plain file. No cgo |
| `topiccache` | Token → topic name map, saved sealed |

## Wire format

- Message content: `zb1.<epoch>.<base64url(nonce || ciphertext)>`,
  XChaCha20-Poly1305 with a random 24-byte nonce. The plaintext is JSON
  `{"t": topic, "c": content, "o": origin, "s": sender name}`, at most
  7000 bytes.
- Keys: `HKDF-SHA256(master, info="zb1/<msg|topic|state/label>/stream=<id>/epoch=<n>")`.
- AAD: `"zb1" || epoch (u32 BE) || stream id (u64 BE) || sender id (u64 BE) || topic token`.
- Topic: `"t." + base64url(HMAC-SHA256(Ktopic, name)[:16])`.
- Local state: `zs1.<epoch>.<base64url(nonce || ciphertext)>`, AAD = label.

`envelope/golden_test.go` pins these bytes against `zlite-relay` v0.1.1.
A change there breaks every deployed peer.

## Build

`make all`: fmt, tidy, vet (linux and darwin), race tests with a 100%
coverage gate, cross builds, license check, no-leak check.

## Licence

MIT.
