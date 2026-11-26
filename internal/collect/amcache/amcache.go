// Package amcache parses Amcache.hve (read through raw NTFS since the file
// is locked): InventoryApplicationFile / File entries with SHA-1 and path,
// and InventoryApplication (installed programs).
package amcache

import (
	"context"
	"strings"
	"time"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/heuristics"
	"github.com/maxb1906/scelle/internal/regf"
	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/timeline"
)

type collector struct{}

func init() { collect.Register(collector{}) }

func (collector) Name() string     { return "amcache" }
func (collector) Volatility() int  { return collect.TierExecution }
func (collector) NeedsAdmin() bool { return true }

func (collector) Collect(ctx context.Context, out seal.Sink) error { return collectAmcache(ctx, out) }

// File is an InventoryApplicationFile (or legacy File) entry.
type File struct {
	Key          string    `json:"key"`
	Path         string    `json:"path"`
	Name         string    `json:"name,omitempty"`
	SHA1         string    `json:"sha1,omitempty"`
	Size         uint64    `json:"size,omitempty"`
	Publisher    string    `json:"publisher,omitempty"`
	Product      string    `json:"product,omitempty"`
	Version      string    `json:"version,omitempty"`
	LinkDate     string    `json:"link_date,omitempty"`
	BinaryType   string    `json:"binary_type,omitempty"`
	IsOSComp     bool      `json:"is_os_component"`
	ProgramID    string    `json:"program_id,omitempty"`
	LastWrite    time.Time `json:"key_last_write"`
	LegacyFormat bool      `json:"legacy_format,omitempty"`
}

// Program is an InventoryApplication entry.
type Program struct {
	Key         string    `json:"key"`
	Name        string    `json:"name"`
	Publisher   string    `json:"publisher,omitempty"`
	Version     string    `json:"version,omitempty"`
	InstallDate string    `json:"install_date,omitempty"`
	RootDir     string    `json:"root_dir,omitempty"`
	Source      string    `json:"source,omitempty"`
	LastWrite   time.Time `json:"key_last_write"`
}

// Result is the parsed hive.
type Result struct {
	Files    []File    `json:"files"`
	Programs []Program `json:"programs"`
	Dirty    bool      `json:"hive_dirty"`
}

func val(k *regf.Key, name string) regf.Value {
	v, _ := k.Value(name)
	return v
}

func sha1(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) == 44 && strings.HasPrefix(s, "0000") {
		return s[4:]
	}
	return s
}

// Parse extracts files and programs.
func Parse(h *regf.Hive) (*Result, error) {
	root, err := h.Root()
	if err != nil {
		return nil, err
	}
	res := &Result{Dirty: h.Dirty}
	if inv, err := root.Open(`Root\InventoryApplicationFile`); err == nil {
		subs, _ := inv.Subkeys()
		for _, k := range subs {
			f := File{Key: k.Name, LastWrite: k.LastWrite,
				Path: val(k, "LowerCaseLongPath").String(), Name: val(k, "Name").String(),
				SHA1: sha1(val(k, "FileId").String()), Publisher: val(k, "Publisher").String(),
				Product: val(k, "ProductName").String(), Version: val(k, "Version").String(),
				LinkDate: val(k, "LinkDate").String(), BinaryType: val(k, "BinaryType").String(),
				IsOSComp: val(k, "IsOsComponent").Uint() == 1, ProgramID: val(k, "ProgramId").String()}
			if v := val(k, "Size"); v.Type == regf.RegQWORD || v.Type == regf.RegDWORD {
				f.Size = v.Uint()
			}
			res.Files = append(res.Files, f)
		}
	}
	if inv, err := root.Open(`Root\InventoryApplication`); err == nil {
		subs, _ := inv.Subkeys()
		for _, k := range subs {
			res.Programs = append(res.Programs, Program{Key: k.Name, LastWrite: k.LastWrite,
				Name: val(k, "Name").String(), Publisher: val(k, "Publisher").String(), Version: val(k, "Version").String(),
				InstallDate: val(k, "InstallDate").String(), RootDir: val(k, "RootDirPath").String(), Source: val(k, "Source").String()})
		}
	}
	// Legacy format (Windows 8 / early 10): Root\File\{volume}\{id} with numeric value names.
	if legacy, err := root.Open(`Root\File`); err == nil {
		vols, _ := legacy.Subkeys()
		for _, vol := range vols {
			files, _ := vol.Subkeys()
			for _, k := range files {
				res.Files = append(res.Files, File{Key: vol.Name + `\` + k.Name, LastWrite: k.LastWrite, LegacyFormat: true,
					Path: val(k, "15").String(), SHA1: sha1(val(k, "101").String()), Publisher: val(k, "1").String(),
					Product: val(k, "0").String(), Version: val(k, "5").String()})
			}
		}
	}
	return res, nil
}

// Events converts files into timeline events (key LastWrite: approximate first run/installation).
func Events(r *Result) []timeline.Event {
	var evs []timeline.Event
	for _, f := range r.Files {
		h := heuristics.Path(f.Path, heuristics.SigUnknown)
		mark := timeline.Max(h.Marking, timeline.Info)
		if mark == timeline.Suspicious {
			mark = timeline.ToCheck
		}
		desc := "Binaire inventorié : " + f.Path
		if f.Publisher != "" {
			desc += " (" + f.Publisher + ")"
		}
		if f.SHA1 != "" {
			desc += " SHA-1 " + f.SHA1
		}
		evs = append(evs, timeline.Event{Time: f.LastWrite, Source: "amcache", Type: "inventaire_fichier",
			Description: desc, Path: f.Path, Marking: mark, Reasons: h.Reasons,
			Reliability: "LastWrite de clé Amcache (≈ première exécution ou installation, pas une preuve d'exécution)",
			Artifact:    "execution/amcache.json"})
	}
	for _, p := range r.Programs {
		evs = append(evs, timeline.Event{Time: p.LastWrite, Source: "amcache", Type: "programme_installe",
			Description: "Programme inventorié : " + p.Name + " " + p.Version + " (" + p.Publisher + ")", Path: p.RootDir,
			Marking: timeline.Info, Reliability: timeline.ReliabilityKeyLastWrite, Artifact: "execution/amcache.json"})
	}
	return evs
}
