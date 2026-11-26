// Package shimcache parses the AppCompatCache registry value (Windows 8+ / 10 / 11).
// On Windows 10/11 an entry proves the presence of a file, NOT its execution.
package shimcache

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
	"unicode/utf16"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/heuristics"
	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/timeline"
)

type collector struct{}

func init() { collect.Register(collector{}) }

func (collector) Name() string     { return "shimcache" }
func (collector) Volatility() int  { return collect.TierExecution }
func (collector) NeedsAdmin() bool { return false }

func (collector) Collect(ctx context.Context, out seal.Sink) error { return collectShimcache(ctx, out) }

// Entry is one cached file.
type Entry struct {
	Position int       `json:"position"`
	Path     string    `json:"path"`
	Modified time.Time `json:"modified,omitempty"`
	DataSize int       `json:"data_size"`
}

var le = binary.LittleEndian

func ft(v uint64) time.Time {
	const epochDiff = 116444736000000000
	if v < epochDiff {
		return time.Time{}
	}
	return time.Unix(0, 0).Add(time.Duration(v-epochDiff) * 100).UTC()
}

func u16(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = le.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

// Parse decodes an AppCompatCache value (Windows 8.0 → 11).
func Parse(b []byte) ([]Entry, error) {
	if len(b) < 0x34 {
		return nil, errors.New("shimcache: value too short")
	}
	var off int
	switch {
	case le.Uint32(b) == 0x30 || le.Uint32(b) == 0x34: // Windows 10 / 11
		off = int(le.Uint32(b))
	case le.Uint32(b) == 0x80:
		off = 0x80 // Windows 8.x
	default:
		return nil, fmt.Errorf("shimcache: unsupported header 0x%x (Windows 7 and earlier not supported)", le.Uint32(b))
	}
	var out []Entry
	for pos := 0; off+12 <= len(b); pos++ {
		sig := string(b[off : off+4])
		if sig != "10ts" && sig != "00ts" {
			break
		}
		size := int(le.Uint32(b[off+8:]))
		e := b[off+12:]
		if size > len(e) || size < 2 {
			return out, errors.New("shimcache: truncated entry")
		}
		e = e[:size]
		pl := int(le.Uint16(e))
		if 2+pl+8 > len(e) {
			return out, errors.New("shimcache: bad path length")
		}
		en := Entry{Position: pos, Path: u16(e[2 : 2+pl])}
		p := 2 + pl
		if sig == "00ts" { // Windows 8: package length + flags precede the time
			if p+10 > len(e) {
				break
			}
			p += 2 + 4 + 4
		}
		if p+8 <= len(e) {
			en.Modified = ft(le.Uint64(e[p:]))
			p += 8
		}
		if p+4 <= len(e) {
			en.DataSize = int(le.Uint32(e[p:]))
		}
		out = append(out, en)
		off += 12 + size
	}
	return out, nil
}

// Events converts entries into timeline events.
func Events(es []Entry) []timeline.Event {
	var evs []timeline.Event
	for _, e := range es {
		res := heuristics.Path(e.Path, heuristics.SigUnknown)
		mark := timeline.Max(res.Marking, timeline.Info)
		if mark == timeline.Suspicious {
			mark = timeline.ToCheck // presence only: never more than "à vérifier"
		}
		evs = append(evs, timeline.Event{Time: e.Modified, Source: "shimcache", Type: "presence_fichier",
			Description: fmt.Sprintf("Fichier vu par le système (position %d) : %s", e.Position, e.Path),
			Path:        e.Path, Marking: mark, Reasons: res.Reasons, Reliability: timeline.ReliabilityShimcache,
			Artifact: "execution/shimcache.json"})
	}
	return evs
}
