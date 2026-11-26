// Package timeline normalises artefacts into a single event schema and renders
// them as a self-contained HTML page and a Timeline Explorer compatible CSV.
package timeline

import (
	"sort"
	"time"
)

// Marking is a triage hint, never a verdict.
type Marking string

const (
	Info       Marking = "info"
	ToCheck    Marking = "a_verifier"
	Suspicious Marking = "suspect"
)

// Rank orders markings from least to most severe.
func (m Marking) Rank() int {
	switch m {
	case Suspicious:
		return 2
	case ToCheck:
		return 1
	}
	return 0
}

// Max returns the most severe of two markings.
func Max(a, b Marking) Marking {
	if b.Rank() > a.Rank() {
		return b
	}
	if a == "" {
		return Info
	}
	return a
}

// Timestamp reliability: what the timestamp actually proves.
const (
	ReliabilityExecution    = "date réelle d'exécution"
	ReliabilityCreation     = "heure de création du processus"
	ReliabilityEvent        = "horodatage de l'événement"
	ReliabilityKeyLastWrite = "LastWrite de clé (dernière modification, pas forcément l'ajout)"
	ReliabilityFileMTime    = "date de modification du fichier"
	ReliabilityFileCTime    = "date de création du fichier"
	ReliabilityShimcache    = "date de modification du fichier listé (Shimcache ≠ exécution)"
	ReliabilityInstall      = "date d'installation déclarée"
	ReliabilityRegistered   = "date d'enregistrement déclarée (modifiable)"
	ReliabilityCollection   = "heure de collecte (état observé)"
)

// Event is the normalised timeline row.
type Event struct {
	Time        time.Time `json:"horodatage_utc"`
	Source      string    `json:"source"`
	Type        string    `json:"type"`
	Description string    `json:"description"`
	User        string    `json:"utilisateur,omitempty"`
	PID         uint32    `json:"pid,omitempty"`
	Path        string    `json:"chemin,omitempty"`
	SHA256      string    `json:"sha256,omitempty"`
	Marking     Marking   `json:"marquage"`
	Reliability string    `json:"fiabilite_horodatage"`
	Reasons     []string  `json:"raisons,omitempty"`
	Artifact    string    `json:"artefact,omitempty"` // path of the raw artefact inside the archive
}

// Window filters events to [ref-d, ref]. d <= 0 keeps everything.
// Events with a zero time are dropped from windowed views.
func Window(evs []Event, ref time.Time, d time.Duration) []Event {
	out := make([]Event, 0, len(evs))
	for _, e := range evs {
		if e.Time.IsZero() {
			continue
		}
		if d > 0 && (e.Time.Before(ref.Add(-d)) || e.Time.After(ref.Add(time.Hour))) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// Sort orders events chronologically (stable on ties).
func Sort(evs []Event) {
	sort.SliceStable(evs, func(i, j int) bool { return evs[i].Time.Before(evs[j].Time) })
}
