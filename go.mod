module github.com/kfet/zulip-seal

go 1.27.3

require (
	filippo.io/age v1.3.2
	golang.org/x/crypto v0.59.0
	golang.org/x/sys v0.50.0
)

require (
	filippo.io/hpke v0.4.0 // indirect
	github.com/kfet/covgate v0.1.2 // indirect
	golang.org/x/term v0.48.0 // indirect
)

tool github.com/kfet/covgate/cmd/covgate
