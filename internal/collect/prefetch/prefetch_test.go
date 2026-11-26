package prefetch

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/timeline"
)

func putU16s(b []byte, s string) {
	for i, c := range utf16.Encode([]rune(s)) {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
}

func filetime(t time.Time) uint64 { return uint64(t.UnixNano()/100) + 116444736000000000 }

// buildV30 creates a minimal version 30 SCCA file (variant with metrics at 0x130).
func buildV30(runs []time.Time, count uint32, files []string) []byte {
	b := make([]byte, 0x400)
	le := binary.LittleEndian
	le.PutUint32(b, 30)
	copy(b[4:], "SCCA")
	putU16s(b[16:], "EVIL.EXE")
	le.PutUint32(b[76:], 0xDEADBEEF)
	fi := b[84:]
	le.PutUint32(fi, 0x130)
	for i, t := range runs {
		le.PutUint64(fi[44+8*i:], filetime(t))
	}
	le.PutUint32(fi[124:], count)
	// File names at 0x200.
	var u []uint16
	for _, f := range files {
		u = append(u, utf16.Encode([]rune(f))...)
		u = append(u, 0)
	}
	for i, c := range u {
		le.PutUint16(b[0x200+2*i:], c)
	}
	le.PutUint32(fi[16:], 0x200)
	le.PutUint32(fi[20:], uint32(2*len(u)))
	// One volume at 0x300 with its device path right after the entry.
	le.PutUint32(fi[24:], 0x300)
	le.PutUint32(fi[28:], 1)
	dev := `\VOLUME{01d9c0ffee}`
	le.PutUint32(b[0x300:], 96)
	le.PutUint32(b[0x304:], uint32(len(dev)))
	le.PutUint32(b[0x310:], 0xCAFE1234)
	putU16s(b[0x300+96:], dev)
	return b
}

func TestParseV30Compressed(t *testing.T) {
	t1 := time.Date(2026, 11, 26, 8, 0, 0, 0, time.UTC)
	t2 := t1.Add(-time.Hour)
	scca := buildV30([]time.Time{t1, t2}, 7, []string{`\VOLUME{01d9c0ffee}\WINDOWS\SYSTEM32\NTDLL.DLL`, `\VOLUME{01d9c0ffee}\USERS\BOB\APPDATA\LOCAL\TEMP\EVIL.EXE`})
	mam := append([]byte("MAM\x04"), 0, 0, 0, 0)
	binary.LittleEndian.PutUint32(mam[4:], uint32(len(scca)))
	mam = append(mam, encodeLiterals(scca)...)
	in, err := Parse("EVIL.EXE-DEADBEEF.pf", mam, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !in.Compressed || in.Executable != "EVIL.EXE" || in.RunCount != 7 || len(in.LastRuns) != 2 || !in.LastRuns[0].Equal(t1) {
		t.Fatalf("%+v", in)
	}
	if in.ExePath != `\VOLUME{01d9c0ffee}\USERS\BOB\APPDATA\LOCAL\TEMP\EVIL.EXE` || len(in.Files) != 2 {
		t.Fatalf("files %+v", in)
	}
	if len(in.Volumes) != 1 || in.Volumes[0].Serial != "CAFE1234" || in.Volumes[0].Device != `\VOLUME{01d9c0ffee}` {
		t.Fatalf("volumes %+v", in.Volumes)
	}
	if _, err := Parse("x", []byte("garbage-garbage-garbage"), nil); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestCollectDir(t *testing.T) {
	dir := t.TempDir()
	scca := buildV30([]time.Time{time.Now().UTC()}, 1, []string{`\VOLUME{1}\USERS\BOB\APPDATA\LOCAL\TEMP\EVIL.EXE`})
	os.WriteFile(filepath.Join(dir, "EVIL.EXE-DEADBEEF.pf"), scca, 0o600)
	os.WriteFile(filepath.Join(dir, "broken.pf"), []byte("x"), 0o600)
	sess, err := seal.NewSession(seal.Config{OutDir: t.TempDir(), BaseName: "T", Encryption: seal.Encryption{Passphrase: "correct horse battery"}})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Abort()
	if err := collectDir(context.Background(), sess.Scope(context.Background(), "prefetch"), dir, nil); err != nil {
		t.Fatal(err)
	}
	evs := sess.Events()
	if len(evs) != 1 || evs[0].Marking != timeline.ToCheck {
		t.Fatalf("%+v", evs)
	}
}
