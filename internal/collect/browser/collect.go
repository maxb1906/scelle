package browser

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/timeline"
)

var chromiums = []struct{ name, rel string }{
	{"Chrome", `AppData\Local\Google\Chrome\User Data`},
	{"Edge", `AppData\Local\Microsoft\Edge\User Data`},
	{"Brave", `AppData\Local\BraveSoftware\Brave-Browser\User Data`},
	{"Chromium", `AppData\Local\Chromium\User Data`},
}

func readSmall(p string, max int64) []byte {
	f, err := seal.OpenReadOnly(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, max))
	return b
}

func native(rel string) string { return filepath.FromSlash(strings.ReplaceAll(rel, `\`, "/")) }

// collectProfiles walks the browser profiles of each user profile directory.
func collectProfiles(ctx context.Context, out seal.Sink, users map[string]string) error {
	if len(users) == 0 {
		return collect.ErrSkipped
	}
	var exts []Extension
	names := make([]string, 0, len(users))
	for u := range users {
		names = append(names, u)
	}
	sort.Strings(names)
	for _, user := range names {
		home := users[user]
		for _, b := range chromiums {
			ud := filepath.Join(home, native(b.rel))
			ents, err := os.ReadDir(ud)
			if err != nil {
				continue
			}
			for _, de := range ents {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if !de.IsDir() {
					continue
				}
				prof := filepath.Join(ud, de.Name())
				var prefs [][]byte
				for _, f := range []string{"Secure Preferences", "Preferences"} {
					if p := readSmall(filepath.Join(prof, f), 64<<20); p != nil {
						prefs = append(prefs, p)
					}
				}
				if len(prefs) == 0 {
					continue
				}
				in := ChromiumInput{Browser: b.name, Profile: de.Name(), User: user, Preferences: prefs}
				in.Manifest = func(id, path string) ([]byte, string, func(string) []byte) {
					dir := path
					if dir == "" || !filepath.IsAbs(dir) {
						vdir := filepath.Join(prof, "Extensions", id)
						vers, _ := os.ReadDir(vdir)
						if len(vers) == 0 {
							return nil, "", nil
						}
						dir = filepath.Join(vdir, vers[len(vers)-1].Name())
					}
					data := readSmall(filepath.Join(dir, "manifest.json"), 4<<20)
					if data == nil {
						return nil, "", nil
					}
					raw := "brut/navigateurs/" + safe(user) + "/" + b.name + "/" + safe(de.Name()) + "/" + safe(id) + "/manifest.json"
					out.CopyFrom(raw, strings.NewReader(string(data)))
					return data, raw, func(loc string) []byte {
						return readSmall(filepath.Join(dir, "_locales", loc, "messages.json"), 4<<20)
					}
				}
				exts = append(exts, ParseChromium(in)...)
			}
		}
		ffDir := filepath.Join(home, native(`AppData\Roaming\Mozilla\Firefox\Profiles`))
		if ents, err := os.ReadDir(ffDir); err == nil {
			for _, de := range ents {
				p := filepath.Join(ffDir, de.Name(), "extensions.json")
				data := readSmall(p, 64<<20)
				if data == nil {
					continue
				}
				raw := "brut/navigateurs/" + safe(user) + "/Firefox/" + safe(de.Name()) + "/extensions.json"
				out.CopyFrom(raw, strings.NewReader(string(data)))
				fx, err := ParseFirefox(data, de.Name(), user)
				if err != nil {
					out.Log("firefox", seal.ResultError, p+": "+err.Error())
					continue
				}
				for i := range fx {
					fx[i].Manifest = raw
				}
				exts = append(exts, fx...)
			}
		}
	}
	var evs []timeline.Event
	for _, e := range exts {
		if !e.InstallTime.IsZero() {
			evs = append(evs, e.Event())
		}
	}
	out.Timeline(evs...)
	return out.WriteJSON("navigateurs/extensions.json", exts)
}

func safe(s string) string {
	r := strings.NewReplacer(`\`, "_", "/", "_", ":", "_", "*", "_", "?", "_", `"`, "_", "<", "_", ">", "_", "|", "_")
	return r.Replace(s)
}
