package persist

import (
	"encoding/binary"
	"testing"
	"time"
	"unicode/utf16"
)

func utf16le(s string, bom bool) []byte {
	u := utf16.Encode([]rune(s))
	var b []byte
	if bom {
		b = []byte{0xFF, 0xFE}
	}
	for _, c := range u {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	return b
}

func TestParseTask(t *testing.T) {
	x := `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Date>2026-11-25T10:00:00</Date><Author>EVIL\bob</Author><URI>\Updater</URI></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger><TimeTrigger/></Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><Hidden>true</Hidden></Settings>
  <Actions Context="Author"><Exec><Command>powershell.exe</Command><Arguments>-w hidden -enc SQBFAFgAKABOAGUAdwAtAE8AYgBqAGUAYwB0AA==</Arguments></Exec></Actions>
</Task>`
	loc := time.FixedZone("CET", 3600)
	tk, err := ParseTask(utf16le(x, true), loc)
	if err != nil {
		t.Fatal(err)
	}
	if tk.URI != `\Updater` || !tk.Hidden || !tk.Enabled || tk.UserID != "S-1-5-18" || len(tk.Triggers) != 2 || len(tk.Exec) != 1 {
		t.Fatalf("%+v", tk)
	}
	if !tk.Registered.Equal(time.Date(2026, 11, 25, 9, 0, 0, 0, time.UTC)) {
		t.Fatal(tk.Registered)
	}
}

func TestParseLNK(t *testing.T) {
	le := binary.LittleEndian
	b := make([]byte, 76)
	le.PutUint32(b, 0x4C)
	copy(b[4:], lnkCLSID)
	le.PutUint32(b[20:], 0x2|0x20|0x80) // LinkInfo, Arguments, Unicode
	ft := uint64(time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC).UnixNano()/100) + 116444736000000000
	le.PutUint64(b[44:], ft)
	target := `C:\Users\bob\AppData\Roaming\upd.exe`
	li := make([]byte, 28)
	le.PutUint32(li[4:], 0x1C)
	le.PutUint32(li[8:], 1)
	le.PutUint32(li[16:], 28)
	li = append(li, []byte(target)...)
	li = append(li, 0)
	le.PutUint32(li[24:], uint32(len(li)))
	li = append(li, 0)
	le.PutUint32(li, uint32(len(li)))
	b = append(b, li...)
	args := utf16le("-silent", false)
	b = le.AppendUint16(b, uint16(len(args)/2))
	b = append(b, args...)
	s, err := ParseLNK(b)
	if err != nil {
		t.Fatal(err)
	}
	if s.Target != target || s.Arguments != "-silent" || s.TargetMTime.Day() != 20 {
		t.Fatalf("%+v", s)
	}
	if _, err := ParseLNK([]byte("garbage")); err == nil {
		t.Fatal("garbage accepted")
	}
}
