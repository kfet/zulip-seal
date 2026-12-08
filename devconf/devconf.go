// Package devconf is the one config shape that programs use to name a
// device (package device) and the stream descriptors it reads, so that
// zlite-bridge, zlite-edge and zulip-acp share it.
//
// JSON:
//
//	{"backend": "tpm", "key_file": "/path/device.json", "tpm": "/dev/tpmrm0",
//	 "descriptors": ["/path/stream-12-epoch-1.json"]}
//	{"backend": "se", "key_file": "...", "helper": "/opt/zulip-seal/zulip-seal-se", ...}
//	{"backend": "file", "key_file": "...", "insecure": true, ...}
package devconf

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/kfet/zulip-seal/device"
	"github.com/kfet/zulip-seal/envelope"
	"github.com/kfet/zulip-seal/se"
	"github.com/kfet/zulip-seal/tpm"
)

// Backends.
const (
	TPM  = "tpm"
	SE   = "se"
	File = "file"
)

// Config names a device and its descriptors.
type Config struct {
	// Backend is "tpm" (Linux), "se" (macOS) or "file" (insecure).
	Backend string `json:"backend"`
	// KeyFile is the device key file (mode 0600): TPM or Secure Enclave
	// blobs, or for "file" the private keys themselves.
	KeyFile string `json:"key_file"`
	// TPM is the TPM device (default /dev/tpmrm0).
	TPM string `json:"tpm,omitempty"`
	// Helper is the absolute path of zulip-seal-se ("se").
	Helper string `json:"helper,omitempty"`
	// Insecure permits the "file" backend.
	Insecure bool `json:"insecure,omitempty"`
	// Descriptors are the stream descriptor files, all epochs.
	Descriptors []string `json:"descriptors"`
}

// The hardware loaders; tests replace them.
var (
	tpmLoad = func(data []byte, path string) (device.Device, error) { return hw(tpm.Load(data, path)) }
	seLoad  = func(data []byte, h se.Helper) (device.Device, error) { return hw(se.Load(data, h)) }
)

// hw keeps a nil device pointer from becoming a non-nil interface.
func hw[D device.Device](d D, err error) (device.Device, error) {
	if err != nil {
		return nil, err
	}
	return d, nil
}

// ErrInsecure refuses the file backend without Insecure, and always
// where hardware is required.
var ErrInsecure = errors.New("devconf: the \"file\" backend keeps private keys in a plain file")

// Validate checks c without touching the disk. requireHardware refuses
// the file backend even with Insecure set.
func (c Config) Validate(requireHardware bool) error {
	var errs []error
	switch c.Backend {
	case TPM, SE:
	case File:
		if requireHardware || !c.Insecure {
			errs = append(errs, fmt.Errorf("%w: use \"tpm\" or \"se\"%s", ErrInsecure, map[bool]string{false: ", or set insecure", true: ""}[requireHardware]))
		}
	default:
		errs = append(errs, fmt.Errorf("devconf: backend %q: want \"tpm\", \"se\" or \"file\"", c.Backend))
	}
	if c.KeyFile == "" {
		errs = append(errs, errors.New("devconf: key_file is required"))
	}
	if c.Backend == SE && !filepath.IsAbs(c.Helper) {
		errs = append(errs, errors.New("devconf: backend \"se\" needs helper, an absolute path"))
	}
	if len(c.Descriptors) == 0 {
		errs = append(errs, errors.New("devconf: descriptors is empty"))
	}
	return errors.Join(errs...)
}

// Check is Validate plus the disk: the key file is mode 0600, the helper
// is safe, the descriptors exist. It does not use the device.
func (c Config) Check(requireHardware bool) error {
	if err := c.Validate(requireHardware); err != nil {
		return err
	}
	var errs []error
	if data, err := device.ReadPrivate(c.KeyFile); err != nil {
		errs = append(errs, err)
	} else {
		clear(data)
	}
	if c.Backend == SE {
		if err := (se.Helper{Path: c.Helper}).Check(); err != nil {
			errs = append(errs, err)
		}
	}
	for _, d := range c.Descriptors {
		if _, err := os.Stat(d); err != nil {
			errs = append(errs, fmt.Errorf("devconf: descriptor: %w", err))
		}
	}
	return errors.Join(errs...)
}

// TPMPath is the TPM device to use.
func (c Config) TPMPath() string {
	if c.TPM == "" {
		return tpm.DefaultPath
	}
	return c.TPM
}

// Open opens the device. alloc holds the raw keys of the file backend
// (device.HeapAlloc when nil). close releases what Open holds.
func (c Config) Open(requireHardware bool, alloc device.Alloc) (d device.Device, close func(), err error) {
	if err := c.Validate(requireHardware); err != nil {
		return nil, nil, err
	}
	if alloc == nil {
		alloc = device.HeapAlloc
	}
	data, err := device.ReadPrivate(c.KeyFile)
	if err != nil {
		return nil, nil, err
	}
	switch c.Backend {
	case TPM:
		d, err = tpmLoad(data, c.TPMPath())
		return d, func() {}, err
	case SE:
		d, err = seLoad(data, se.Helper{Path: c.Helper})
		return d, func() {}, err
	}
	f, err := device.OpenFile(data, alloc)
	if err != nil {
		return nil, nil, err
	}
	return f, f.Close, nil
}

// Ring opens the device and loads every descriptor into a new ring.
// The keys of the ring go to regions from alloc.
func (c Config) Ring(requireHardware bool, alloc device.Alloc) (*envelope.Ring, func(), error) {
	d, closeDev, err := c.Open(requireHardware, alloc)
	if err != nil {
		return nil, nil, err
	}
	r := envelope.NewRing(d, alloc)
	release := func() { r.Close(); closeDev() }
	for _, p := range c.Descriptors {
		data, err := os.ReadFile(p)
		if err == nil {
			err = r.AddDescriptor(data)
		}
		if err != nil {
			release()
			return nil, nil, fmt.Errorf("devconf: %s: %w", p, err)
		}
	}
	return r, release, nil
}
