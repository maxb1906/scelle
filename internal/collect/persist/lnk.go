package persist

import (
	"bytes"
	"encoding/binary"
	"errors"
	"time"
	"unicode/utf16"
)

// Shortcut is the useful content of a .lnk file.
type Shortcut struct {
	Target      string    `json:"target,omitempty"`
	Arguments   string    `json:"arguments,omitempty"`
	WorkingDir  string    `json:"working_dir,omitempty"`
	Relative    string    `json:"relative_path,omitempty"`
	Description string    `json:"description,omitempty"`
	Icon        string    `json:"icon,omitempty"`
	TargetMTime time.Time `json:"target_mtime,omitempty"`
	TargetCTime time.Time `json:"target_ctime,omitempty"`
}

var lnkCLSID = []byte{0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}

func lnkTime(b []byte) time.Time {
	ft := binary.LittleEndian.Uint64(b)
	const epochDiff = 116444736000000000
	if ft < epochDiff {
		return time.Time{}
	}
	return time.Unix(0, 0).Add(time.Duration(ft-epochDiff) * 100).UTC()
}

func cstr(b []byte, off int) string {
	if off <= 0 || off >= len(b) {
		return ""
	}
	end := bytes.IndexByte(b[off:], 0)
	if end < 0 {
		return ""
	}
	return string(b[off : off+end]) // ANSI: best effort
}

func wcstr(b []byte, off int) string {
	if off <= 0 || off >= len(b) {
		return ""
	}
	var u []uint16
	for i := off; i+1 < len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i:])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}

// ParseLNK decodes a Shell Link (MS-SHLLINK) file.
func ParseLNK(b []byte) (*Shortcut, error) {
	le := binary.LittleEndian
	if len(b) < 76 || le.Uint32(b) != 0x4C || !bytes.Equal(b[4:20], lnkCLSID) {
		return nil, errors.New("lnk: bad header")
	}
	flags := le.Uint32(b[20:])
	s := &Shortcut{TargetCTime: lnkTime(b[28:]), TargetMTime: lnkTime(b[44:])}
	off := 76
	if flags&0x1 != 0 {
		if off+2 > len(b) {
			return s, errors.New("lnk: truncated id list")
		}
		off += 2 + int(le.Uint16(b[off:]))
	}
	if flags&0x2 != 0 {
		if off+28 > len(b) {
			return s, errors.New("lnk: truncated link info")
		}
		li := b[off:]
		size := int(le.Uint32(li))
		if size > len(li) || size < 28 {
			return s, errors.New("lnk: bad link info")
		}
		li = li[:size]
		hdr := le.Uint32(li[4:])
		liFlags := le.Uint32(li[8:])
		var base, suffix string
		if hdr >= 0x24 && size >= 0x24 {
			base = wcstr(li, int(le.Uint32(li[28:])))
			suffix = wcstr(li, int(le.Uint32(li[32:])))
		}
		if base == "" && liFlags&1 != 0 {
			base = cstr(li, int(le.Uint32(li[16:])))
		}
		if suffix == "" {
			suffix = cstr(li, int(le.Uint32(li[24:])))
		}
		if liFlags&2 != 0 && base == "" { // network share
			if cn := int(le.Uint32(li[20:])); cn > 0 && cn+20 <= len(li) {
				base = cstr(li[cn:], int(le.Uint32(li[cn+8:])))
				if base != "" && suffix != "" {
					base += `\`
				}
			}
		}
		s.Target = base + suffix
		off += size
	}
	unicode := flags&0x80 != 0
	readStr := func() string {
		if off+2 > len(b) {
			return ""
		}
		n := int(le.Uint16(b[off:]))
		off += 2
		if unicode {
			if off+2*n > len(b) {
				off = len(b)
				return ""
			}
			u := make([]uint16, n)
			for i := range u {
				u[i] = le.Uint16(b[off+2*i:])
			}
			off += 2 * n
			return string(utf16.Decode(u))
		}
		if off+n > len(b) {
			off = len(b)
			return ""
		}
		str := string(b[off : off+n])
		off += n
		return str
	}
	if flags&0x4 != 0 {
		s.Description = readStr()
	}
	if flags&0x8 != 0 {
		s.Relative = readStr()
	}
	if flags&0x10 != 0 {
		s.WorkingDir = readStr()
	}
	if flags&0x20 != 0 {
		s.Arguments = readStr()
	}
	if flags&0x40 != 0 {
		s.Icon = readStr()
	}
	if s.Target == "" && s.Relative != "" {
		s.Target = s.Relative
	}
	return s, nil
}
