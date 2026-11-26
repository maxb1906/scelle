package ntfs

import "io"

// SectorReader adapts a raw volume handle, which only accepts reads aligned
// on the sector size, to arbitrary ReadAt calls.
type SectorReader struct {
	R     io.ReaderAt
	Block int64 // power of two, e.g. 4096
}

func (s SectorReader) ReadAt(p []byte, off int64) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	start := off &^ (s.Block - 1)
	end := (off + int64(len(p)) + s.Block - 1) &^ (s.Block - 1)
	buf := make([]byte, end-start)
	n, err := s.R.ReadAt(buf, start)
	avail := int64(n) - (off - start)
	if avail <= 0 {
		if err == nil {
			err = io.EOF
		}
		return 0, err
	}
	c := copy(p, buf[off-start:off-start+min64(avail, int64(len(p)))])
	if c < len(p) && err == nil {
		err = io.EOF
	}
	if c == len(p) {
		err = nil
	}
	return c, err
}

func min64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}
