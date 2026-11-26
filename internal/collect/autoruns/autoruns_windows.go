//go:build windows

package autoruns

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/collect/persist"
	"github.com/maxb1906/scelle/internal/ntfs"
	"github.com/maxb1906/scelle/internal/regf"
	"github.com/maxb1906/scelle/internal/regview"
	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/timeline"
	"github.com/maxb1906/scelle/internal/win"
)

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// StartupFile is a file found in a Startup folder.
type StartupFile struct {
	persist.Entry
	File     string            `json:"file"`
	Size     int64             `json:"size"`
	MTime    time.Time         `json:"mtime"`
	Shortcut *persist.Shortcut `json:"shortcut,omitempty"`
}

func safeName(s string) string {
	r := strings.NewReplacer(`\`, "_", "/", "_", ":", "_", "*", "_", "?", "_", `"`, "_", "<", "_", ">", "_", "|", "_")
	return r.Replace(s)
}

func collectAutoruns(ctx context.Context, out seal.Sink) error {
	o := collect.OptionsFrom(ctx)
	base := persist.BaseVars(os.Environ())
	var entries []persist.Entry

	if sw, err := regview.Live(registry.LOCAL_MACHINE, "SOFTWARE"); err == nil {
		entries = append(entries, persist.RegistryEntries(persist.Hive{Software: sw, Label: `HKLM\SOFTWARE`,
			Machine: true, Vars: base, Exists: exists})...)
		sw.Close()
	} else {
		out.Log("hklm", seal.ResultError, err.Error())
	}

	profiles := win.UserProfiles()
	loaded := map[string]bool{}
	for _, sid := range win.Subkeys(registry.USERS) {
		loaded[sid] = true
	}
	sids := make([]string, 0, len(profiles))
	for sid := range profiles {
		sids = append(sids, sid)
	}
	sort.Strings(sids)
	var hiveNotes []string
	for _, sid := range sids {
		if ctx.Err() != nil {
			break
		}
		profile := profiles[sid]
		user := win.SIDName(sid)
		vars := persist.UserVars(base, profile)
		if loaded[sid] {
			sw, err := regview.Live(registry.USERS, sid+`\Software`)
			if err != nil {
				continue
			}
			entries = append(entries, persist.RegistryEntries(persist.Hive{Software: sw, Label: `HKU\` + sid + `\Software`,
				User: user, Vars: vars, Exists: exists})...)
			sw.Close()
			continue
		}
		// Profile not loaded: read NTUSER.DAT offline (raw NTFS when possible).
		path := filepath.Join(profile, "NTUSER.DAT")
		data, method, err := ntfs.ReadLocked(path, 1<<30)
		if err != nil {
			hiveNotes = append(hiveNotes, fmt.Sprintf("%s (%s): %v", user, path, err))
			continue
		}
		out.Log("read_hive", seal.ResultOK, fmt.Sprintf("%s read via %s (%d bytes)", path, method, len(data)))
		h, err := regf.Open(data)
		if err != nil {
			hiveNotes = append(hiveNotes, fmt.Sprintf("%s: %v", path, err))
			continue
		}
		if h.Dirty {
			out.Log("read_hive", seal.ResultInfo, path+": hive dirty, transaction logs not replayed (recent changes may be missing)")
		}
		root, err := regview.FromHive(h)
		if err != nil {
			continue
		}
		sw, err := regview.Open(root, "Software")
		if err != nil {
			continue
		}
		entries = append(entries, persist.RegistryEntries(persist.Hive{Software: sw, Label: path + `\Software`,
			User: user, Vars: vars, Exists: exists})...)
		if o.Profile == collect.Full {
			out.CopyFrom("brut/ruches/"+safeName(user)+"_NTUSER.DAT", bytes.NewReader(data))
		}
	}
	if len(hiveNotes) > 0 {
		out.Log("read_hive", seal.ResultError, strings.Join(hiveNotes, "; "))
		if !o.Elevated {
			out.Shared().AppendString(collect.KeyPartial, "ruches NTUSER.DAT des profils non connectés illisibles sans droits administrateur")
		}
	}

	for i := range entries {
		persist.Evaluate(&entries[i], true)
	}
	var evs []timeline.Event
	for i := range entries {
		evs = append(evs, entries[i].Event("registre", "persistance/registre.json"))
	}
	if err := out.WriteJSON("persistance/registre.json", entries); err != nil {
		return err
	}

	// Startup folders.
	var startup []StartupFile
	dirs := map[string]string{} // dir → user
	if pd := base["PROGRAMDATA"]; pd != "" {
		dirs[filepath.Join(pd, `Microsoft\Windows\Start Menu\Programs\StartUp`)] = "Tous les utilisateurs"
	}
	for sid, profile := range profiles {
		dirs[filepath.Join(profile, `AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`)] = win.SIDName(sid)
	}
	for dir, user := range dirs {
		ents, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, de := range ents {
			if de.IsDir() || strings.EqualFold(de.Name(), "desktop.ini") {
				continue
			}
			full := filepath.Join(dir, de.Name())
			info, _ := de.Info()
			sf := StartupFile{File: full}
			if info != nil {
				sf.Size, sf.MTime = info.Size(), info.ModTime().UTC()
			}
			sf.Entry = persist.Entry{Mechanism: "dossier_demarrage", Location: dir, Name: de.Name(), User: user,
				LastWrite: sf.MTime, TimeKind: timeline.ReliabilityFileMTime}
			raw := "brut/demarrage/" + safeName(user) + "/" + safeName(de.Name())
			if sf.Size <= 8<<20 {
				if f, err := seal.OpenReadOnly(full); err == nil {
					buf, _ := io.ReadAll(io.LimitReader(f, 8<<20))
					f.Close()
					out.CopyFrom(raw, bytes.NewReader(buf))
					if strings.EqualFold(filepath.Ext(full), ".lnk") {
						if s, err := persist.ParseLNK(buf); err == nil {
							sf.Shortcut = s
							sf.Command = strings.TrimSpace(s.Target + " " + s.Arguments)
						}
					}
				}
			}
			if sf.Command == "" {
				sf.Command = full
			}
			vars := base
			sf.Image, sf.Payload = persist.Resolve(sf.Command, vars, exists)
			persist.Evaluate(&sf.Entry, true)
			ext := strings.ToLower(filepath.Ext(full))
			switch ext {
			case ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".ps1", ".bat", ".cmd", ".scr":
				sf.Flag(timeline.Suspicious, "Script ou exécutable "+ext+" dans un dossier Démarrage")
			}
			ev := sf.Entry.Event("demarrage", raw)
			startup = append(startup, sf)
			evs = append(evs, ev)
		}
	}
	out.WriteJSON("persistance/demarrage.json", startup)
	out.Timeline(evs...)
	return ctx.Err()
}
