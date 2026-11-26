//go:build windows

package tasks

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/collect/persist"
	"github.com/maxb1906/scelle/internal/regview"
	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/timeline"
	"github.com/maxb1906/scelle/internal/win"
)

// Record merges the XML definition and the TaskCache registry entry.
type Record struct {
	Path       string           `json:"path"`
	XMLFile    string           `json:"xml_file,omitempty"`
	XMLRaw     string           `json:"xml_raw,omitempty"` // path in the archive
	Task       *persist.Task    `json:"task,omitempty"`
	CacheID    string           `json:"taskcache_id,omitempty"`
	HasSD      *bool            `json:"taskcache_has_sd,omitempty"`
	Index      *uint64          `json:"taskcache_index,omitempty"`
	Created    time.Time        `json:"taskcache_created,omitempty"`
	LastRun    time.Time        `json:"taskcache_last_run,omitempty"`
	KeyWrite   time.Time        `json:"taskcache_last_write,omitempty"`
	Entries    []persist.Entry  `json:"actions,omitempty"`
	Marking    timeline.Marking `json:"marking"`
	Reasons    []string         `json:"reasons,omitempty"`
	ParseError string           `json:"parse_error,omitempty"`
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func filetime(b []byte, off int) time.Time {
	if len(b) < off+8 {
		return time.Time{}
	}
	t := win.FiletimeToTime(binary.LittleEndian.Uint64(b[off:]))
	if !win.PlausibleTime(t) {
		return time.Time{}
	}
	return t
}

func collectTasks(ctx context.Context, out seal.Sink) error {
	o := collect.OptionsFrom(ctx)
	vars := persist.BaseVars(os.Environ())
	recs := map[string]*Record{}
	get := func(p string) *Record {
		k := strings.ToLower(p)
		if r, ok := recs[k]; ok {
			return r
		}
		r := &Record{Path: p}
		recs[k] = r
		return r
	}

	// 1) XML definitions.
	dir := filepath.Join(vars["SYSTEMROOT"], `System32\Tasks`)
	var walkErr []string
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			walkErr = append(walkErr, err.Error())
			return nil
		}
		if d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		tp := `\` + rel
		r := get(tp)
		r.XMLFile = p
		f, err := seal.OpenReadOnly(p)
		if err != nil {
			r.ParseError = err.Error()
			return nil
		}
		b, _ := io.ReadAll(io.LimitReader(f, 4<<20))
		f.Close()
		r.XMLRaw = "brut/taches/" + filepath.ToSlash(rel) + ".xml"
		out.CopyFrom(r.XMLRaw, bytes.NewReader(b))
		t, err := persist.ParseTask(b, time.Local)
		if err != nil {
			r.ParseError = err.Error()
			return nil
		}
		r.Task = t
		return nil
	})
	if len(walkErr) > 0 {
		out.Log("tasks_dir", seal.ResultError, strings.Join(walkErr, "; "))
		if !o.Elevated {
			out.Shared().AppendString(collect.KeyPartial, "tâches planifiées : dossier System32\\Tasks partiellement illisible sans droits administrateur")
		}
	}

	// 2) TaskCache (registry): Tree\<path> → Id, SD, Index; Tasks\{Id} → DynamicInfo.
	cacheBase := `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache`
	tasksKey, _ := regview.Live(registry.LOCAL_MACHINE, cacheBase+`\Tasks`)
	if tree, err := regview.Live(registry.LOCAL_MACHINE, cacheBase+`\Tree`); err == nil {
		var walk func(k regview.Key, path string, depth int)
		walk = func(k regview.Key, path string, depth int) {
			if depth > 32 {
				return
			}
			for _, name := range k.SubkeyNames() {
				sk, err := k.Subkey(name)
				if err != nil {
					continue
				}
				p := path + `\` + name
				if id := regview.Str(sk, "Id"); id != "" {
					r := get(p)
					r.CacheID = id
					_, hasSD := regview.Get(sk, "SD")
					r.HasSD = &hasSD
					if v, ok := regview.Get(sk, "Index"); ok {
						idx := v.Num
						r.Index = &idx
					}
					r.KeyWrite = sk.LastWrite()
					if tasksKey != nil {
						if tk, err := tasksKey.Subkey(id); err == nil {
							if v, ok := regview.Get(tk, "DynamicInfo"); ok {
								r.Created = filetime(v.Raw, 4)
								r.LastRun = filetime(v.Raw, 12)
							}
							tk.Close()
						}
					}
				}
				walk(sk, p, depth+1)
				sk.Close()
			}
		}
		walk(tree, "", 0)
		tree.Close()
	} else {
		out.Log("taskcache", seal.ResultError, err.Error())
	}
	if tasksKey != nil {
		tasksKey.Close()
	}

	// 3) Evaluate.
	var list []*Record
	var evs []timeline.Event
	for _, r := range recs {
		list = append(list, r)
		r.Marking = timeline.Info
		flag := func(m timeline.Marking, why string) {
			r.Marking = timeline.Max(r.Marking, m)
			r.Reasons = append(r.Reasons, why)
		}
		if r.HasSD != nil && !*r.HasSD {
			flag(timeline.Suspicious, "Tâche cachée : descripteur de sécurité (SD) supprimé du TaskCache")
		}
		if r.Index != nil && *r.Index == 0 && r.CacheID != "" {
			flag(timeline.ToCheck, "Index TaskCache à 0 (tâche masquée de certains outils)")
		}
		if r.XMLFile == "" && r.CacheID != "" {
			flag(timeline.Suspicious, "Tâche présente dans le registre sans fichier XML")
		}
		if r.XMLFile != "" && r.CacheID == "" && o.Elevated {
			flag(timeline.ToCheck, "Fichier XML sans entrée TaskCache")
		}
		when := r.Created
		kind := "date de création (TaskCache DynamicInfo)"
		if r.Task != nil {
			if r.Task.Hidden {
				flag(timeline.ToCheck, "Tâche marquée Hidden")
			}
			if when.IsZero() && !r.Task.Registered.IsZero() {
				when, kind = r.Task.Registered, timeline.ReliabilityRegistered
			}
			for _, a := range r.Task.Exec {
				cmd := strings.TrimSpace(a.Command + " " + a.Arguments)
				e := persist.Entry{Mechanism: "tache", Location: r.Path, Name: r.Path, Command: cmd, User: r.Task.UserID}
				e.Image, e.Payload = persist.Resolve(cmd, vars, exists)
				persist.Evaluate(&e, true)
				r.Marking = timeline.Max(r.Marking, e.Marking)
				r.Reasons = append(r.Reasons, e.Reasons...)
				r.Entries = append(r.Entries, e)
			}
		}
		if when.IsZero() {
			when, kind = r.KeyWrite, timeline.ReliabilityKeyLastWrite
		}
		desc := "Tâche " + r.Path
		var path, sum, user string
		if len(r.Entries) > 0 {
			desc += " : " + r.Entries[0].Command
			path, sum = r.Entries[0].Image, r.Entries[0].SHA256
		} else if r.Task != nil && len(r.Task.ComHandlers) > 0 {
			desc += " : ComHandler " + strings.Join(r.Task.ComHandlers, ", ")
		}
		if r.Task != nil {
			user = r.Task.UserID
			if n := win.SIDName(user); n != "" {
				user = n
			}
			if len(r.Task.Triggers) > 0 {
				desc += fmt.Sprintf(" [déclencheurs : %s]", strings.Join(r.Task.Triggers, ", "))
			}
		}
		artifact := r.XMLRaw
		if artifact == "" {
			artifact = "persistance/taches.json"
		}
		evs = append(evs, timeline.Event{Time: when, Source: "taches", Type: "tache_planifiee", Description: desc,
			User: user, Path: path, SHA256: sum, Marking: r.Marking, Reasons: r.Reasons, Reliability: kind, Artifact: artifact})
		if !r.LastRun.IsZero() {
			evs = append(evs, timeline.Event{Time: r.LastRun, Source: "taches", Type: "tache_derniere_execution",
				Description: "Dernière exécution de la tâche " + r.Path, Path: path, Marking: r.Marking,
				Reliability: "dernière exécution (TaskCache DynamicInfo)", Artifact: "persistance/taches.json"})
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Path < list[j].Path })
	out.Timeline(evs...)
	return out.WriteJSON("persistance/taches.json", list)
}
