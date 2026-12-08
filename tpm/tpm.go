// Package tpm is the Linux TPM 2.0 backend of package device.
//
// The P-256 key is made in the TPM and never leaves it: every ECDH is a
// TPM2_ECDH_ZGen. A TPM has no ML-KEM, so the ML-KEM-768 seed is sealed
// in a TPM data object: it is opened (TPM2_Unseal) for one
// decapsulation, used and zeroed. The expanded ML-KEM key lives in the
// Go heap only during that call.
//
// Both objects are children of the TCG reference ECC storage root key
// (SRK) of the owner hierarchy, which the TPM makes again from its seed
// on each use; the key file holds only their TPM-encrypted blobs, which
// open on this TPM only. The owner hierarchy must have no password.
package tpm

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"sync"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/kfet/zulip-seal/device"
)

// DefaultPath is the kernel's TPM resource manager.
const DefaultPath = "/dev/tpmrm0"

// Open is the transport seam: it opens the TPM at path.
var Open = openTPM

var b64 = base64.RawURLEncoding

// fileJSON is the key file: TPM blobs and the public key.
type fileJSON struct {
	V       int    `json:"v"`
	ECPub   string `json:"ec_public"`
	ECPriv  string `json:"ec_private"`
	KEMPub  string `json:"seed_public"`
	KEMPriv string `json:"seed_private"`
	Public  string `json:"public"`
}

// Device is a TPM-backed device.Device.
type Device struct {
	path string
	pub  device.Public
	blob fileJSON
	mu   sync.Mutex
}

var eccKeyTemplate = tpm2.TPMTPublic{
	Type:    tpm2.TPMAlgECC,
	NameAlg: tpm2.TPMAlgSHA256,
	ObjectAttributes: tpm2.TPMAObject{
		FixedTPM:            true,
		FixedParent:         true,
		SensitiveDataOrigin: true,
		UserWithAuth:        true,
		NoDA:                true,
		Decrypt:             true,
	},
	Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
		CurveID: tpm2.TPMECCNistP256,
		Scheme: tpm2.TPMTECCScheme{
			Scheme:  tpm2.TPMAlgECDH,
			Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDH, &tpm2.TPMSKeySchemeECDH{HashAlg: tpm2.TPMAlgSHA256}),
		},
	}),
}

var sealTemplate = tpm2.TPMTPublic{
	Type:    tpm2.TPMAlgKeyedHash,
	NameAlg: tpm2.TPMAlgSHA256,
	ObjectAttributes: tpm2.TPMAObject{
		FixedTPM:     true,
		FixedParent:  true,
		UserWithAuth: true,
		NoDA:         true,
	},
	Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgKeyedHash, &tpm2.TPMSKeyedHashParms{
		Scheme: tpm2.TPMTKeyedHashScheme{Scheme: tpm2.TPMAlgNull},
	}),
}

// session runs f with the TPM open and the SRK made; it flushes the SRK
// and closes the TPM after.
func session(path string, f func(t transport.TPM, srk tpm2.AuthHandle) error) error {
	t, err := Open(path)
	if err != nil {
		return fmt.Errorf("tpm: open %s: %w", path, err)
	}
	defer t.Close()
	rsp, err := tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate)}.Execute(t)
	if err != nil {
		return fmt.Errorf("tpm: storage root key: %w", err)
	}
	defer tpm2.FlushContext{FlushHandle: rsp.ObjectHandle}.Execute(t)
	return f(t, tpm2.AuthHandle{Handle: rsp.ObjectHandle, Name: rsp.Name, Auth: tpm2.PasswordAuth(nil)})
}

// Create makes a new key pair in the TPM at tpmPath and returns the key
// file contents. The ML-KEM seed is made here and sealed in the TPM.
func Create(tpmPath string) ([]byte, error) {
	seed := make([]byte, mlkem.SeedSize)
	defer clear(seed)
	rand.Read(seed)
	kemKey, _ := mlkem.NewDecapsulationKey768(seed) // a SeedSize seed cannot fail
	var fj fileJSON
	var ecPub *ecdh.PublicKey
	err := session(tpmPath, func(t transport.TPM, srk tpm2.AuthHandle) error {
		ec, err := tpm2.Create{ParentHandle: srk, InPublic: tpm2.New2B(eccKeyTemplate)}.Execute(t)
		if err != nil {
			return fmt.Errorf("tpm: create P-256 key: %w", err)
		}
		sealed, err := tpm2.Create{ParentHandle: srk, InPublic: tpm2.New2B(sealTemplate),
			InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
				Data: tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: seed}),
			}}}.Execute(t)
		if err != nil {
			return fmt.Errorf("tpm: seal ML-KEM seed: %w", err)
		}
		ecPub = mustECDHPub(ec.OutPublic)
		fj = fileJSON{V: 1,
			ECPub: b64.EncodeToString(tpm2.Marshal(ec.OutPublic)), ECPriv: b64.EncodeToString(tpm2.Marshal(ec.OutPrivate)),
			KEMPub: b64.EncodeToString(tpm2.Marshal(sealed.OutPublic)), KEMPriv: b64.EncodeToString(tpm2.Marshal(sealed.OutPrivate))}
		return nil
	})
	if err != nil {
		return nil, err
	}
	fj.Public = device.Public{EC: ecPub, KEM: kemKey.EncapsulationKey()}.String()
	out, _ := json.MarshalIndent(fj, "", "  ")
	return append(out, '\n'), nil
}

// Load reads a key file made by Create. It does not touch the TPM: the
// first ECDH or Decapsulate does.
func Load(data []byte, tpmPath string) (*Device, error) {
	var fj fileJSON
	if err := json.Unmarshal(data, &fj); err != nil || fj.V != 1 {
		return nil, fmt.Errorf("tpm: key file: %w", errors.Join(errors.New("not a TPM key file"), err))
	}
	pub, err := device.ParsePublic(fj.Public)
	if err != nil {
		return nil, fmt.Errorf("tpm: key file: %w", err)
	}
	for _, s := range []string{fj.ECPub, fj.ECPriv, fj.KEMPub, fj.KEMPriv} {
		if _, err := b64.DecodeString(s); err != nil || s == "" {
			return nil, errors.New("tpm: key file: bad blob")
		}
	}
	return &Device{path: tpmPath, pub: pub, blob: fj}, nil
}

// LoadFile is Load of a file.
func LoadFile(keyFile, tpmPath string) (*Device, error) {
	data, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, err
	}
	return Load(data, tpmPath)
}

func blobs(pubS, privS string) (tpm2.TPM2BPublic, tpm2.TPM2BPrivate, error) {
	pb, _ := b64.DecodeString(pubS)
	vb, _ := b64.DecodeString(privS)
	pub, err := tpm2.Unmarshal[tpm2.TPM2BPublic](pb)
	if err != nil {
		return tpm2.TPM2BPublic{}, tpm2.TPM2BPrivate{}, fmt.Errorf("tpm: key blob: %w", err)
	}
	priv, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](vb)
	if err != nil {
		return tpm2.TPM2BPublic{}, tpm2.TPM2BPrivate{}, fmt.Errorf("tpm: key blob: %w", err)
	}
	return *pub, *priv, nil
}

// withObject loads one child of the SRK and runs f with it.
func (d *Device) withObject(pubS, privS string, f func(t transport.TPM, h tpm2.AuthHandle) error) error {
	pub, priv, err := blobs(pubS, privS)
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return session(d.path, func(t transport.TPM, srk tpm2.AuthHandle) error {
		rsp, err := tpm2.Load{ParentHandle: srk, InPublic: pub, InPrivate: priv}.Execute(t)
		if err != nil {
			return fmt.Errorf("tpm: load key (is this the TPM that made it?): %w", err)
		}
		defer tpm2.FlushContext{FlushHandle: rsp.ObjectHandle}.Execute(t)
		return f(t, tpm2.AuthHandle{Handle: rsp.ObjectHandle, Name: rsp.Name, Auth: tpm2.PasswordAuth(nil)})
	})
}

// Public returns the public key.
func (d *Device) Public() device.Public { return d.pub }

// Hardware reports true.
func (d *Device) Hardware() bool { return true }

// ECDH runs TPM2_ECDH_ZGen with peer.
func (d *Device) ECDH(peer *ecdh.PublicKey) ([]byte, error) {
	x, y, _ := tpm2.ECCPoint(peer) // a valid P-256 key always has a point
	in := tpm2.TPMSECCPoint{
		X: tpm2.TPM2BECCParameter{Buffer: x.FillBytes(make([]byte, 32))},
		Y: tpm2.TPM2BECCParameter{Buffer: y.FillBytes(make([]byte, 32))},
	}
	var z []byte
	err := d.withObject(d.blob.ECPub, d.blob.ECPriv, func(t transport.TPM, h tpm2.AuthHandle) error {
		rsp, err := tpm2.ECDHZGen{KeyHandle: h, InPoint: tpm2.New2B(in)}.Execute(t)
		if err != nil {
			return fmt.Errorf("tpm: ECDH: %w", err)
		}
		out, _ := rsp.OutPoint.Contents()
		z = new(big.Int).SetBytes(out.X.Buffer).FillBytes(make([]byte, 32))
		return nil
	})
	return z, err
}

// Decapsulate unseals the ML-KEM seed, decapsulates and zeroes it.
func (d *Device) Decapsulate(ct []byte) ([]byte, error) {
	var ss []byte
	err := d.withObject(d.blob.KEMPub, d.blob.KEMPriv, func(t transport.TPM, h tpm2.AuthHandle) error {
		rsp, err := tpm2.Unseal{ItemHandle: h}.Execute(t)
		if err != nil {
			return fmt.Errorf("tpm: unseal ML-KEM seed: %w", err)
		}
		seed := rsp.OutData.Buffer
		defer clear(seed)
		k, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			return fmt.Errorf("tpm: ML-KEM seed: %w", err)
		}
		ss, err = k.Decapsulate(ct)
		return err
	})
	return ss, err
}
