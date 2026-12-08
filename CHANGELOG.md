# Changelog

## [Unreleased]

## [0.3.0]

### Changed
- **Breaking, new wire format (`zb2`, `zkb2`, `zs2`).** Keys are now device key pairs (P-256 + ML-KEM-768) with a hybrid KEM (X-Wing-style HKDF-SHA256 combiner, ChaCha20-Poly1305). A stream descriptor, passed out of band, wraps the topic key of an epoch to every party; each sender posts its sender key, wrapped to every party, in the stream's keys topic. No shared master key; X25519 and age are gone.

### Added
- `device` (key pair, insecure `File` backend), `kem`, `tpm` (Linux TPM 2.0: ECDH in the TPM, ML-KEM seed sealed by the TPM), `se` (macOS Secure Enclave through the Swift helper `zulip-seal-se`, with Secure Enclave ML-KEM-768 on macOS 26 and later).
- `devconf`: one JSON config shape for a device and its descriptors, shared by zlite-relay and zulip-acp; `requireHardware` refuses the file backend.
- Threat model in the README, including harvest-now-decrypt-later and what stays in memory.

### Removed
- `keyfile`, `enroll`, `keysource` (replaced by `device` and the backends).

## [0.2.1]

### Fixed
- `keysource` also refuses a plugin directory that group or others can write: the plugin binary in it could be replaced.

## [0.2.0]

### Added
- `keysource`: read a key file from an age file wrapped to a plugin identity (Secure Enclave via age-plugin-se, TPM via age-plugin-tpm; the plugin is looked up only in a configured directory and must not be group- or world-writable), from a systemd credential, or from a plain file (reported as insecure).
- `secmem` on macOS: `New` uses `mmap` + `mlock`; `Harden` sets the core limit to zero and denies debugger attach.
- `secmem.Protect`: no core dumps (macOS: and no debugger attach) without making a Linux process non-dumpable.

## [0.1.1]

### Fixed
- `secmem` builds on every Linux architecture: where x/sys does not name `memfd_secret` (for example 32-bit arm), `New` and `Harden` return `ErrUnsupported`.

## [0.1.0]

### Added
- First release: `envelope`, `keyfile`, `secmem`, `enroll` and `topiccache`, moved from `zlite-relay` v0.1.1 without change to the wire format. Golden vectors pin the format.
