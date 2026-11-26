package amcache

import (
	"testing"
	"time"

	"github.com/maxb1906/scelle/internal/regf"
	"github.com/maxb1906/scelle/internal/regf/regftest"
	"github.com/maxb1906/scelle/internal/timeline"
)

func TestParse(t *testing.T) {
	lw := time.Date(2026, 11, 24, 15, 0, 0, 0, time.UTC)
	hive := regftest.Build(&regftest.Node{Name: "{root}", Children: []*regftest.Node{{Name: "Root", Children: []*regftest.Node{
		{Name: "InventoryApplicationFile", Children: []*regftest.Node{
			{Name: "evil.exe|1234", LastWrite: lw, Values: []regftest.Val{
				regftest.SZ("LowerCaseLongPath", `c:\users\bob\appdata\local\temp\evil.exe`),
				regftest.SZ("FileId", "0000a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"),
				regftest.QWORD("Size", 4096), regftest.SZ("Publisher", ""),
			}},
		}},
		{Name: "InventoryApplication", Children: []*regftest.Node{
			{Name: "0000abc", LastWrite: lw, Values: []regftest.Val{regftest.SZ("Name", "7-Zip"), regftest.SZ("Publisher", "Igor Pavlov")}},
		}},
	}}}})
	h, _ := regf.Open(hive)
	r, err := Parse(h)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Files) != 1 || r.Files[0].SHA1 != "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3" || r.Files[0].Size != 4096 || !r.Files[0].LastWrite.Equal(lw) {
		t.Fatalf("%+v", r.Files)
	}
	if len(r.Programs) != 1 || r.Programs[0].Name != "7-Zip" {
		t.Fatalf("%+v", r.Programs)
	}
	evs := Events(r)
	if len(evs) != 2 || evs[0].Marking != timeline.ToCheck {
		t.Fatalf("%+v", evs)
	}
}
