//go:build !windows

package ntfs

import (
	"io"
	"os"
)

// ReadLocked reads a file; on non-Windows hosts this is a plain read.
func ReadLocked(path string, max int64) ([]byte, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	if max > 0 {
		if st, err := f.Stat(); err == nil && st.Size() > max {
			return nil, "", ErrTooLarge
		}
	}
	b, err := io.ReadAll(f)
	return b, MethodNormal, err
}

// CloseVolumes releases raw volume handles.
func CloseVolumes() {}
