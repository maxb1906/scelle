package timeline

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"
	"time"
)

func sample() []Event {
	ref := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	return []Event{
		{Time: ref.Add(-1 * time.Hour), Source: "processus", Type: "creation", Description: `evil </script><img src=x onerror=alert(1)>`, Marking: Suspicious},
		{Time: ref.Add(-72 * time.Hour), Source: "prefetch", Type: "execution", Description: "old", Path: `=HYPERLINK("x")`},
		{Source: "dns", Description: "no time"},
	}
}

func TestWindow(t *testing.T) {
	ref := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	if n := len(Window(sample(), ref, 48*time.Hour)); n != 1 {
		t.Fatalf("48h window: %d", n)
	}
	if n := len(Window(sample(), ref, 0)); n != 2 {
		t.Fatalf("all: %d", n)
	}
}

func TestHTMLIsSelfContainedAndEscaped(t *testing.T) {
	var b bytes.Buffer
	if err := WriteHTML(&b, Header{Title: "T", WindowHours: 48}, sample()); err != nil {
		t.Fatal(err)
	}
	s := b.String()
	if strings.Count(s, "</script>") != 2 {
		t.Fatal("event data closed the script element")
	}
	for _, bad := range []string{"http://", "https://", "<link ", "src=\"http"} {
		if strings.Contains(s, bad) {
			t.Fatalf("external reference %q", bad)
		}
	}
}

func TestCSV(t *testing.T) {
	var b bytes.Buffer
	if err := WriteCSV(&b, sample()); err != nil {
		t.Fatal(err)
	}
	r := csv.NewReader(strings.NewReader(strings.TrimPrefix(b.String(), "\xEF\xBB\xBF")))
	recs, err := r.ReadAll()
	if err != nil || len(recs) != 4 || len(recs[0]) != len(CSVHeader) {
		t.Fatal(err, len(recs))
	}
	if !strings.HasPrefix(recs[2][6], "'=") {
		t.Fatalf("formula not neutralised: %q", recs[2][6])
	}
}
