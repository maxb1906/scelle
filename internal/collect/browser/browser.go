// Package browser collects browser extensions (Chrome, Edge, Brave, Firefox):
// id, name, version, permissions, install date and source.
package browser

import (
	"context"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/timeline"
)

type collector struct{}

func init() { collect.Register(collector{}) }

func (collector) Name() string     { return "navigateurs" }
func (collector) Volatility() int  { return collect.TierPersistence }
func (collector) NeedsAdmin() bool { return false }

func (collector) Collect(ctx context.Context, out seal.Sink) error { return collectBrowsers(ctx, out) }

// Extension is one installed extension.
type Extension struct {
	Browser         string           `json:"browser"`
	Profile         string           `json:"profile"`
	User            string           `json:"user,omitempty"`
	ID              string           `json:"id"`
	Name            string           `json:"name"`
	Version         string           `json:"version,omitempty"`
	Description     string           `json:"description,omitempty"`
	Permissions     []string         `json:"permissions,omitempty"`
	HostPermissions []string         `json:"host_permissions,omitempty"`
	InstallTime     time.Time        `json:"install_time,omitempty"`
	Source          string           `json:"source"`
	FromStore       bool             `json:"from_store"`
	Enabled         bool             `json:"enabled"`
	Path            string           `json:"path,omitempty"`
	Manifest        string           `json:"manifest_raw,omitempty"`
	Marking         timeline.Marking `json:"marking"`
	Reasons         []string         `json:"reasons,omitempty"`
}

var chromeLocations = map[int]string{0: "invalide", 1: "store", 2: "externe (préférences)", 3: "externe (registre)",
	4: "décompressée (mode développeur)", 5: "composant", 6: "externe (préférences, téléchargée)",
	7: "stratégie (téléchargée)", 8: "ligne de commande", 9: "stratégie", 10: "composant externe", 11: "installation par défaut"}

type manifest struct {
	Name            string          `json:"name"`
	Version         string          `json:"version"`
	Description     string          `json:"description"`
	DefaultLocale   string          `json:"default_locale"`
	Permissions     []any           `json:"permissions"`
	OptionalPerms   []any           `json:"optional_permissions"`
	HostPermissions []string        `json:"host_permissions"`
	ContentScripts  []contentScript `json:"content_scripts"`
}

type contentScript struct {
	Matches []string `json:"matches"`
}

func strList(l []any) []string {
	var out []string
	for _, x := range l {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// webkitTime converts Chrome's microseconds since 1601 (as a decimal string).
func webkitTime(s string) time.Time {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || n <= 11644473600000000 {
		return time.Time{}
	}
	return time.UnixMicro(n - 11644473600000000).UTC()
}

// ChromiumInput feeds ParseChromium.
type ChromiumInput struct {
	Browser, Profile, User string
	Preferences            [][]byte // Secure Preferences, Preferences
	// Manifest returns manifest.json (and its archive path) for an extension
	// (id, absolute path when unpacked), plus a messages.json lookup.
	Manifest func(id, path string) (data []byte, raw string, messages func(locale string) []byte)
}

func resolveMsg(s, locale string, messages func(string) []byte) string {
	if !strings.HasPrefix(s, "__MSG_") || messages == nil {
		return s
	}
	key := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(s, "__MSG_"), "__"))
	for _, loc := range []string{locale, "en", "en_US", "fr"} {
		if loc == "" {
			continue
		}
		b := messages(loc)
		if b == nil {
			continue
		}
		var m map[string]struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(b, &m) != nil {
			continue
		}
		for k, v := range m {
			if strings.ToLower(k) == key && v.Message != "" {
				return v.Message
			}
		}
	}
	return s
}

// ParseChromium extracts extensions from a Chromium profile.
func ParseChromium(in ChromiumInput) []Extension {
	settings := map[string]map[string]any{}
	for _, b := range in.Preferences {
		var p struct {
			Extensions struct {
				Settings map[string]map[string]any `json:"settings"`
			} `json:"extensions"`
		}
		if json.Unmarshal(b, &p) != nil {
			continue
		}
		for id, s := range p.Extensions.Settings {
			if cur, ok := settings[id]; ok {
				for k, v := range s {
					if _, exists := cur[k]; !exists {
						cur[k] = v
					}
				}
			} else {
				settings[id] = s
			}
		}
	}
	var out []Extension
	for id, s := range settings {
		e := Extension{Browser: in.Browser, Profile: in.Profile, User: in.User, ID: id, Enabled: true}
		loc := -1
		if f, ok := s["location"].(float64); ok {
			loc = int(f)
		}
		e.Source = chromeLocations[loc]
		if e.Source == "" {
			e.Source = "inconnue"
		}
		e.FromStore, _ = s["from_webstore"].(bool)
		if loc == 1 {
			e.FromStore = true
		}
		if st, ok := s["state"].(float64); ok && st == 0 {
			e.Enabled = false
		}
		if dr, ok := s["disable_reasons"].(float64); ok && dr != 0 {
			e.Enabled = false
		}
		if t, ok := s["install_time"].(string); ok {
			e.InstallTime = webkitTime(t)
		} else if t, ok := s["first_install_time"].(string); ok {
			e.InstallTime = webkitTime(t)
		}
		e.Path, _ = s["path"].(string)
		var m manifest
		var messages func(string) []byte
		if in.Manifest != nil {
			data, raw, msg := in.Manifest(id, e.Path)
			e.Manifest, messages = raw, msg
			json.Unmarshal(data, &m)
		}
		if m.Name == "" {
			if mm, ok := s["manifest"].(map[string]any); ok {
				b, _ := json.Marshal(mm)
				json.Unmarshal(b, &m)
			}
		}
		if m.Name == "" && loc == 5 {
			continue // component without manifest: internal browser feature
		}
		e.Name = resolveMsg(m.Name, m.DefaultLocale, messages)
		e.Description = resolveMsg(m.Description, m.DefaultLocale, messages)
		e.Version = m.Version
		e.Permissions = append(strList(m.Permissions), strList(m.OptionalPerms)...)
		e.HostPermissions = m.HostPermissions
		for _, cs := range m.ContentScripts {
			e.HostPermissions = append(e.HostPermissions, cs.Matches...)
		}
		evaluate(&e, loc == 4 || loc == 8, !e.FromStore && loc != 5 && loc != 10 && loc != 11 && loc != 9 && loc != 7)
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

var dangerous = map[string]bool{"webRequest": true, "webRequestBlocking": true, "nativeMessaging": true, "debugger": true,
	"proxy": true, "cookies": true, "clipboardRead": true, "management": true, "scripting": true, "tabCapture": true,
	"desktopCapture": true, "history": true, "downloads": true, "declarativeNetRequestWithHostAccess": true}

func broad(hosts []string, perms []string) bool {
	for _, h := range append(append([]string{}, hosts...), perms...) {
		switch h {
		case "<all_urls>", "*://*/*", "http://*/*", "https://*/*", "*://*/", "http://*/", "https://*/":
			return true
		}
	}
	return false
}

func evaluate(e *Extension, unpacked, offStore bool) {
	e.Marking = timeline.Info
	add := func(m timeline.Marking, why string) {
		e.Marking = timeline.Max(e.Marking, m)
		e.Reasons = append(e.Reasons, why)
	}
	var risky []string
	for _, p := range e.Permissions {
		if dangerous[p] {
			risky = append(risky, p)
		}
	}
	wide := broad(e.HostPermissions, e.Permissions)
	if unpacked {
		add(timeline.ToCheck, "Extension chargée hors store ("+e.Source+")")
	} else if offStore {
		add(timeline.ToCheck, "Extension non installée depuis le store ("+e.Source+")")
	}
	if (unpacked || offStore) && wide && len(risky) > 0 {
		add(timeline.Suspicious, "Accès à tous les sites et permissions sensibles ("+strings.Join(risky, ", ")+") hors store")
	}
}

// ParseFirefox extracts extensions from extensions.json.
func ParseFirefox(b []byte, profile, user string) ([]Extension, error) {
	var x struct {
		Addons []struct {
			ID            string `json:"id"`
			Version       string `json:"version"`
			Type          string `json:"type"`
			Location      string `json:"location"`
			Active        bool   `json:"active"`
			UserDisabled  bool   `json:"userDisabled"`
			InstallDate   int64  `json:"installDate"`
			SourceURI     string `json:"sourceURI"`
			SignedState   *int   `json:"signedState"`
			Path          string `json:"path"`
			DefaultLocale struct {
				Name        string `json:"name"`
				Description string `json:"description"`
			} `json:"defaultLocale"`
			UserPermissions struct {
				Permissions []string `json:"permissions"`
				Origins     []string `json:"origins"`
			} `json:"userPermissions"`
		} `json:"addons"`
	}
	if err := json.Unmarshal(b, &x); err != nil {
		return nil, err
	}
	var out []Extension
	for _, a := range x.Addons {
		if a.Type != "extension" || a.Location == "app-builtin" || a.Location == "app-system-defaults" || a.Location == "app-system-addons" {
			continue
		}
		e := Extension{Browser: "Firefox", Profile: profile, User: user, ID: a.ID, Name: a.DefaultLocale.Name,
			Description: a.DefaultLocale.Description, Version: a.Version, Permissions: a.UserPermissions.Permissions,
			HostPermissions: a.UserPermissions.Origins, Enabled: a.Active && !a.UserDisabled, Path: a.Path,
			Source: a.Location, FromStore: strings.HasPrefix(a.SourceURI, "https://addons.mozilla.org/")}
		if a.InstallDate > 0 {
			e.InstallTime = time.UnixMilli(a.InstallDate).UTC()
		}
		unsigned := a.SignedState != nil && *a.SignedState <= 0
		evaluate(&e, unsigned || strings.HasPrefix(a.SourceURI, "file:"), !e.FromStore && a.Location != "app-profile")
		if unsigned {
			e.Marking = timeline.Max(e.Marking, timeline.ToCheck)
			e.Reasons = append(e.Reasons, "Extension non signée par Mozilla")
		}
		out = append(out, e)
	}
	return out, nil
}

// Event converts an extension into a timeline row.
func (e Extension) Event() timeline.Event {
	state := "active"
	if !e.Enabled {
		state = "désactivée"
	}
	return timeline.Event{Time: e.InstallTime, Source: "navigateur", Type: "extension_installee",
		Description: e.Browser + " (" + e.Profile + ") : " + e.Name + " " + e.Version + " [" + e.ID + "], source " + e.Source + ", " + state,
		User:        e.User, Path: e.Path, Marking: e.Marking, Reasons: e.Reasons, Reliability: timeline.ReliabilityInstall,
		Artifact: "navigateurs/extensions.json"}
}
