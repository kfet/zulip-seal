# zulip-seal agent notes

Use idiomatic Go. Keep it simple. Write all prose in ASD-STE100.

This is a library. Its wire format is shared by deployed peers
(`zlite-bridge`, `zlite-edge`, `zulip-acp`): never change the bytes that
`envelope/golden_test.go` pins. A new format needs a new version prefix.

The TPM backend tests use the go-tpm simulator (cgo, test only). The Swift
helper `se/helper/main.swift` is built in CI on macOS; no runner has a
Secure Enclave.

Never log keys, plaintext or topic names. No deployment values (hosts,
domains, emails, ids) in the tree; `make all` runs `scripts/check-no-leak.sh`.

Finish every change with `make all` (100% coverage gate; `*_must.go` holds
only unreachable panic helpers).

Release: bump `VERSION`, add the `CHANGELOG.md` section, commit, tag
`vX.Y.Z` on main, `make publish`.
