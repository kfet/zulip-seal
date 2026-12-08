package enroll

import "filippo.io/age"

// mustIdentity makes an identity. GenerateX25519Identity fails only when
// crypto/rand fails, which is fatal.
func mustIdentity() *age.X25519Identity {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		panic(err)
	}
	return id
}
