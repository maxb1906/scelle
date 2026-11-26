package shimcache

import (
	"encoding/binary"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/maxb1906/scelle/internal/timeline"
)

func entry(path string, t time.Time, data []byte) []byte {
	le := binary.LittleEndian
	u := utf16.Encode([]rune(path))
	body := le.AppendUint16(nil, uint16(2*len(u)))
	for _, c := range u {
		body = le.AppendUint16(body, c)
	}
	body = le.AppendUint64(body, uint64(t.UnixNano()/100)+116444736000000000)
	body = le.AppendUint32(body, uint32(len(data)))
	body = append(body, data...)
	h := append([]byte("10ts"), 0, 0, 0, 0)
	h = le.AppendUint32(h, uint32(len(body)))
	return append(h, body...)
}

func TestParseWin10(t *testing.T) {
	t1 := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	b := make([]byte, 0x34)
	binary.LittleEndian.PutUint32(b, 0x34)
	b = append(b, entry(`C:\Users\bob\AppData\Local\Temp\evil.exe`, t1, []byte{1, 2})...)
	b = append(b, entry(`C:\Windows\System32\notepad.exe`, t1.Add(-time.Hour), nil)...)
	es, err := Parse(b)
	if err != nil || len(es) != 2 {
		t.Fatal(err, es)
	}
	if es[0].Path != `C:\Users\bob\AppData\Local\Temp\evil.exe` || !es[0].Modified.Equal(t1) || es[0].DataSize != 2 || es[1].Position != 1 {
		t.Fatalf("%+v", es)
	}
	evs := Events(es)
	if evs[0].Marking != timeline.ToCheck || evs[1].Marking != timeline.Info {
		t.Fatalf("%+v", evs)
	}
	if _, err := Parse(make([]byte, 0x40)); err == nil {
		t.Fatal("unknown header accepted")
	}
}
