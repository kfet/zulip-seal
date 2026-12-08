module github.com/kfet/zulip-seal

go 1.27.3

require (
	github.com/google/go-tpm v0.9.8
	golang.org/x/crypto v0.59.0
	golang.org/x/sys v0.50.0
)

require (
	github.com/google/go-tpm-tools v0.3.13-0.20230620182252-4639ecce2aba // indirect
	github.com/kfet/covgate v0.1.2 // indirect
)

tool github.com/kfet/covgate/cmd/covgate
