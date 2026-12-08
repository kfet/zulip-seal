//go:build windows

package tpm

import (
	"errors"

	"github.com/google/go-tpm/tpm2/transport"
)

// openTPM fails: the Windows TPM is not supported.
func openTPM(string) (transport.TPMCloser, error) {
	return nil, errors.New("tpm: Windows is not supported")
}
