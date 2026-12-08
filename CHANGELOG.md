# Changelog

## [Unreleased]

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
