package timeline

import (
	"encoding/csv"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"time"
)

// CSVHeader matches the normalised schema; Timeline Explorer reads it as-is.
var CSVHeader = []string{"horodatage_utc", "source", "type", "description", "utilisateur", "pid",
	"chemin", "sha256", "marquage", "fiabilite_horodatage", "raisons", "artefact"}

// WriteCSV writes events as UTF-8 CSV (with BOM so that Excel shows accents).
func WriteCSV(w io.Writer, evs []Event) error {
	if _, err := w.Write([]byte("\xEF\xBB\xBF")); err != nil {
		return err
	}
	cw := csv.NewWriter(w)
	if err := cw.Write(CSVHeader); err != nil {
		return err
	}
	for _, e := range evs {
		pid := ""
		if e.PID != 0 {
			pid = strconv.FormatUint(uint64(e.PID), 10)
		}
		ts := ""
		if !e.Time.IsZero() {
			ts = e.Time.UTC().Format(time.RFC3339Nano)
		}
		if err := cw.Write([]string{ts, e.Source, e.Type, csvSafe(e.Description), csvSafe(e.User), pid,
			csvSafe(e.Path), e.SHA256, string(e.Marking), e.Reliability, csvSafe(strings.Join(e.Reasons, " | ")), e.Artifact}); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// csvSafe neutralises spreadsheet formula injection (values come from the analysed machine).
func csvSafe(s string) string {
	if s != "" && strings.ContainsAny(s[:1], "=+-@\t\r") {
		return "'" + s
	}
	return s
}

// Header describes the collection for the HTML page.
type Header struct {
	Title       string    `json:"title"`
	Case        string    `json:"case"`
	Operator    string    `json:"operator"`
	Host        string    `json:"host"`
	CollectedAt time.Time `json:"collectedAt"`
	Window      string    `json:"window"`      // e.g. "48h" or "tout"
	WindowHours float64   `json:"windowHours"` // 0 = everything
	Partial     bool      `json:"partial"`
	Notes       []string  `json:"notes,omitempty"`
}

type page struct {
	Header  Header                `json:"header"`
	Sources map[string]SourceNote `json:"sources"`
	Events  []Event               `json:"events"`
}

// WriteHTML renders a single self-contained HTML file (no external resource).
func WriteHTML(w io.Writer, h Header, evs []Event) error {
	Sort(evs)
	data, err := json.Marshal(page{Header: h, Sources: Sources, Events: evs})
	if err != nil {
		return err
	}
	// json.Marshal escapes <, > and &, so the blob cannot close the script element.
	out := strings.Replace(htmlTemplate, "/*DATA*/", string(data), 1)
	_, err = io.WriteString(w, out)
	return err
}
