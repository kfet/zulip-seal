//go:build !windows

package tpm

import (
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

// openTPM opens a TPM character device (Linux: /dev/tpmrm0).
func openTPM(path string) (transport.TPMCloser, error) { return linuxtpm.Open(path) }
