package regf

import (
	"bytes"
	"testing"
	"time"

	"github.com/maxb1906/scelle/internal/regf/regftest"
)

func TestReadBuiltHive(t *testing.T) {
	lw := time.Date(2026, 11, 25, 8, 30, 0, 0, time.UTC)
	big := bytes.Repeat([]byte{0xAB}, 40000)
	hive := regftest.Build(&regftest.Node{Name: "ROOT", Children: []*regftest.Node{
		{Name: "Software", Children: []*regftest.Node{
			{Name: "Microsoft", Children: []*regftest.Node{
				{Name: "Windows", Children: []*regftest.Node{
					{Name: "CurrentVersion", Children: []*regftest.Node{
						{Name: "Run", LastWrite: lw, Values: []regftest.Val{
							regftest.SZ("Updater", `C:\Users\bob\AppData\Roaming\upd.exe -q`),
							regftest.SZ("Évé", "unicode"),
							regftest.DWORD("n", 42),
							regftest.QWORD("q", 1<<40),
							{Name: "big", Type: RegBinary, Data: big},
						}},
					}},
				}},
			}},
		}},
	}})
	h, err := Open(hive)
	if err != nil {
		t.Fatal(err)
	}
	root, err := h.Root()
	if err != nil {
		t.Fatal(err)
	}
	run, err := root.Open(`software\MICROSOFT\Windows\CurrentVersion\Run`)
	if err != nil {
		t.Fatal(err)
	}
	if !run.LastWrite.Equal(lw) {
		t.Fatalf("lastwrite %v", run.LastWrite)
	}
	v, err := run.Value("updater")
	if err != nil || v.String() != `C:\Users\bob\AppData\Roaming\upd.exe -q` {
		t.Fatalf("%v %q", err, v.String())
	}
	if v, _ := run.Value("Évé"); v.String() != "unicode" {
		t.Fatal("unicode name")
	}
	if v, _ := run.Value("n"); v.Uint() != 42 {
		t.Fatal("dword")
	}
	if v, _ := run.Value("q"); v.Uint() != 1<<40 {
		t.Fatal("qword")
	}
	if v, _ := run.Value("big"); !bytes.Equal(v.Data, big) {
		t.Fatalf("big data %d", len(v.Data))
	}
	n := 0
	root.Walk(func(string, *Key) bool { n++; return true })
	if n != 6 {
		t.Fatalf("walk %d", n)
	}
}

func TestCorruptDoesNotPanic(t *testing.T) {
	hive := regftest.Build(&regftest.Node{Name: "R", Children: []*regftest.Node{{Name: "A", Values: []regftest.Val{regftest.SZ("x", "y")}}}})
	for i := 4096; i < len(hive); i += 7 {
		b := append([]byte(nil), hive...)
		b[i] ^= 0xFF
		h, err := Open(b)
		if err != nil {
			continue
		}
		if r, err := h.Root(); err == nil {
			r.Walk(func(_ string, k *Key) bool { k.Values(); return true })
		}
	}
	if _, err := Open([]byte("nope")); err != ErrNotHive {
		t.Fatal("not hive")
	}
}
