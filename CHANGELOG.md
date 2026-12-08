# Changelog

## [Unreleased]

## [0.1.1]

### Fixed
- `secmem` builds on every Linux architecture: where x/sys does not name `memfd_secret` (for example 32-bit arm), `New` and `Harden` return `ErrUnsupported`.

## [0.1.0]

### Added
- First release: `envelope`, `keyfile`, `secmem`, `enroll` and `topiccache`, moved from `zlite-relay` v0.1.1 without change to the wire format. Golden vectors pin the format.
