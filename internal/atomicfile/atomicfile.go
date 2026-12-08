// Package atomicfile replaces a file in one step, so a reader never sees a
// partial write.
package atomicfile

import "os"

// Write writes data with mode 0600 to path+".tmp", then renames it to path.
func Write(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}
