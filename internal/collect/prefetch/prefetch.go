// Package prefetch parses Windows Prefetch files (*.pf): executable name,
// run count, up to 8 last run times and referenced files.
package prefetch

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/seal"
)

type collector struct{}

func init() { collect.Register(collector{}) }

func (collector) Name() string     { return "prefetch" }
func (collector) Volatility() int  { return collect.TierExecution }
func (collector) NeedsAdmin() bool { return true }

func (collector) Collect(ctx context.Context, out seal.Sink) error { return collectPrefetch(ctx, out) }

// Info is a parsed prefetch file.
type Info struct {
	File        string      `json:"file"`
	Version     uint32      `json:"version"`
	Executable  string      `json:"executable"`
	Hash        string      `json:"hash"`
	RunCount    uint32      `json:"run_count"`
	LastRuns    []time.Time `json:"last_runs"`
	Volumes     []Volume    `json:"volumes,omitempty"`
	Files       []string    `json:"referenced_files,omitempty"`
	ExePath     string      `json:"executable_path,omitempty"`
	Compressed  bool        `json:"compressed"`
	ParseErrors []string    `json:"parse_errors,omitempty"`
}

// Volume is a volume referenced by the trace.
type Volume struct {
	Device  string    `json:"device"`
	Serial  string    `json:"serial"`
	Created time.Time `json:"created,omitempty"`
}

var le = binary.LittleEndian

// Decompressor decompresses Xpress Huffman data.
type Decompressor func(in []byte, size int) ([]byte, error)

func ft(b []byte) time.Time {
	v := le.Uint64(b)
	const epochDiff = 116444736000000000
	if v < epochDiff {
		return time.Time{}
	}
	return time.Unix(0, 0).Add(time.Duration(v-epochDiff) * 100).UTC()
}

func u16s(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		c := le.Uint16(b[i:])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}

// Decompress unwraps a MAM container (Windows 10+). Uncompressed SCCA is returned as is.
func Decompress(raw []byte, dec Decompressor) ([]byte, bool, error) {
	if len(raw) >= 8 && string(raw[:3]) == "MAM" {
		sig := raw[3]
		size := int(le.Uint32(raw[4:]))
		if size <= 0 || size > 64<<20 {
			return nil, true, errors.New("prefetch: bad MAM size")
		}
		body := raw[8:]
		if sig&0x80 != 0 { // CRC32 present
			if len(body) < 4 {
				return nil, true, errors.New("prefetch: truncated MAM")
			}
			body = body[4:]
		}
		if sig&0x0F != 4 {
			return nil, true, fmt.Errorf("prefetch: unsupported MAM compression %d", sig&0x0F)
		}
		if dec == nil {
			dec = DecompressXpressHuffman
		}
		out, err := dec(body, size)
		if err != nil {
			// Fall back to the portable implementation.
			out, err = DecompressXpressHuffman(body, size)
		}
		return out, true, err
	}
	return raw, false, nil
}

// Parse decodes a prefetch file.
func Parse(name string, raw []byte, dec Decompressor) (*Info, error) {
	b, compressed, err := Decompress(raw, dec)
	if err != nil {
		return nil, err
	}
	if len(b) < 84 || string(b[4:8]) != "SCCA" {
		return nil, errors.New("prefetch: not a SCCA file")
	}
	in := &Info{File: name, Version: le.Uint32(b), Compressed: compressed,
		Executable: u16s(b[16:76]), Hash: fmt.Sprintf("%08X", le.Uint32(b[76:]))}
	fi := b[84:]
	need := func(n int) bool { return len(fi) >= n }
	var runOff, runCount int
	nRuns := 8
	switch in.Version {
	case 17:
		runOff, runCount, nRuns = 36, 60, 1
	case 23:
		runOff, runCount, nRuns = 44, 68, 1
	case 26, 30, 31:
		runOff, runCount = 44, 124
		if in.Version != 26 && le.Uint32(fi) == 0x128 {
			runCount = 116
		}
	default:
		return nil, fmt.Errorf("prefetch: unsupported version %d", in.Version)
	}
	if !need(runCount + 4) {
		return nil, errors.New("prefetch: truncated file information")
	}
	for i := 0; i < nRuns; i++ {
		if t := ft(fi[runOff+8*i:]); !t.IsZero() {
			in.LastRuns = append(in.LastRuns, t)
		}
	}
	in.RunCount = le.Uint32(fi[runCount:])

	// Referenced file names.
	fnOff, fnSize := int(le.Uint32(fi[16:])), int(le.Uint32(fi[20:]))
	if fnOff > 0 && fnOff+fnSize <= len(b) {
		for _, s := range strings.Split(utf16All(b[fnOff:fnOff+fnSize]), "\x00") {
			if s != "" {
				in.Files = append(in.Files, s)
			}
		}
	} else if fnSize > 0 {
		in.ParseErrors = append(in.ParseErrors, "filename strings out of bounds")
	}
	exe := strings.ToUpper(in.Executable)
	for _, f := range in.Files {
		if strings.HasSuffix(strings.ToUpper(f), `\`+exe) {
			in.ExePath = f
			break
		}
	}

	// Volumes.
	vOff, vCount := int(le.Uint32(fi[24:])), int(le.Uint32(fi[28:]))
	entry := 104
	if in.Version == 17 {
		entry = 40
	} else if in.Version >= 30 {
		entry = 96
	}
	for i := 0; i < vCount && i < 64; i++ {
		base := vOff + i*entry
		if base+entry > len(b) || base+20 > len(b) {
			break
		}
		v := b[base:]
		pOff, pLen := int(le.Uint32(v)), int(le.Uint32(v[4:]))
		var dev string
		if p := vOff + pOff; pOff > 0 && p+2*pLen <= len(b) {
			dev = u16s(b[p : p+2*pLen])
		}
		in.Volumes = append(in.Volumes, Volume{Device: dev, Created: ft(v[8:]), Serial: fmt.Sprintf("%08X", le.Uint32(v[16:]))})
	}
	return in, nil
}

func utf16All(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = le.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}
