//go:build windows

package ntfs

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
)

var (
	volMu   sync.Mutex
	volumes = map[string]*liveVolume{}
)

type liveVolume struct {
	f   *os.File
	v   *Volume
	err error
}

// openVolume opens \\.\X: read-only (administrator rights required).
func openVolume(letter string) (*Volume, error) {
	letter = strings.ToUpper(letter)
	volMu.Lock()
	defer volMu.Unlock()
	if lv, ok := volumes[letter]; ok {
		return lv.v, lv.err
	}
	lv := &liveVolume{}
	volumes[letter] = lv
	p := windows.StringToUTF16Ptr(`\\.\` + letter)
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		lv.err = fmt.Errorf("open volume %s: %w", letter, err)
		return nil, lv.err
	}
	lv.f = os.NewFile(uintptr(h), `\\.\`+letter)
	lv.v, lv.err = Open(SectorReader{R: lv.f, Block: 4096})
	return lv.v, lv.err
}

// ReadLocked reads a file through the raw NTFS volume (works for files locked
// by the system), falling back to a normal read-only open.
func ReadLocked(path string, max int64) ([]byte, string, error) {
	abs, _ := filepath.Abs(path)
	vol := filepath.VolumeName(abs)
	if len(vol) == 2 && vol[1] == ':' {
		if v, err := openVolume(vol); err == nil {
			b, rerr := v.ReadFile(abs[2:], max)
			if rerr == nil {
				return b, MethodRaw, nil
			}
			if rerr == ErrTooLarge {
				return nil, "", rerr
			}
		}
	}
	u, err := windows.UTF16PtrFromString(abs)
	if err != nil {
		return nil, "", err
	}
	h, err := windows.CreateFile(u, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, "", fmt.Errorf("%s: %w (raw NTFS read unavailable)", path, err)
	}
	f := os.NewFile(uintptr(h), abs)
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
func CloseVolumes() {
	volMu.Lock()
	defer volMu.Unlock()
	for k, lv := range volumes {
		if lv.f != nil {
			lv.f.Close()
		}
		delete(volumes, k)
	}
}
