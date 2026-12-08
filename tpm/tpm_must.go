package tpm

import (
	"crypto/ecdh"

	"github.com/google/go-tpm/tpm2"
)

// mustECDHPub reads the P-256 public key from the TPM's own answer to
// TPM2_Create with eccKeyTemplate. The TPM always returns a P-256 ECC
// public area there; a failure means a broken TPM, which is fatal.
func mustECDHPub(out tpm2.TPM2BPublic) *ecdh.PublicKey {
	pub, err := out.Contents()
	if err != nil {
		panic(err)
	}
	point, err := pub.Unique.ECC()
	if err != nil {
		panic(err)
	}
	parms, err := pub.Parameters.ECCDetail()
	if err != nil {
		panic(err)
	}
	k, err := tpm2.ECDHPub(parms, point)
	if err != nil {
		panic(err)
	}
	return k
}
