//go:build linux

package linuxpersist

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"time"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/collect/linuxfs"
	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/timeline"
)

type collector struct{}

func init() { collect.Register(collector{}) }

func (collector) Name() string     { return "persistance_linux" }
func (collector) Volatility() int  { return collect.TierPersistence }
func (collector) NeedsAdmin() bool { return false }

// Entry is one persistence file.
type Entry struct {
	Kind     string           `json:"kind"` // cron | systemd | rc | preload | ssh | profil | module
	Path     string           `json:"path"`
	Size     int64            `json:"size"`
	Modified time.Time        `json:"modified,omitzero"`
	SHA256   string           `json:"sha256,omitempty"`
	Archived string           `json:"archived,omitempty"`
	Detail   string           `json:"detail,omitempty"`
	Marking  timeline.Marking `json:"marking"`
	Reasons  []string         `json:"reasons,omitempty"`
}

var (
	downloadExec = regexp.MustCompile(`(?i)(curl|wget)[^\n|;]*\|\s*(ba|da|z)?sh\b`)
	tmpRef       = regexp.MustCompile(`(^|[\s"'=:])(/tmp|/var/tmp|/dev/shm)/`)
	revShell     = regexp.MustCompile(`/dev/tcp/|\bnc(at)?\b[^\n]*\s-e\s|base64\s+(-d|--decode)`)
)

// Assess marks a persistence file from its content.
func Assess(e *Entry, content string, since time.Time) {
	add := func(m timeline.Marking, why string) {
		e.Marking = timeline.Max(e.Marking, m)
		e.Reasons = append(e.Reasons, why)
	}
	if e.Kind == "preload" && strings.TrimSpace(stripComments(content)) != "" {
		add(timeline.Suspicious, "/etc/ld.so.preload non vide (injection de bibliothèque)")
	}
	if downloadExec.MatchString(content) {
		add(timeline.Suspicious, "télécharge et exécute un script (curl|wget … | sh)")
	}
	if revShell.MatchString(content) {
		add(timeline.Suspicious, "shell inversé ou contenu encodé")
	}
	if e.Kind != "module" && tmpRef.MatchString(content) {
		add(timeline.ToCheck, "référence un dossier temporaire")
	}
	if !since.IsZero() && e.Modified.After(since) {
		if e.Kind == "ssh" {
			add(timeline.Suspicious, "clé SSH autorisée modifiée dans la fenêtre d'analyse")
		} else {
			add(timeline.ToCheck, "modifié dans la fenêtre d'analyse")
		}
	}
}

func stripComments(s string) string {
	var b strings.Builder
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			b.WriteString(l + "\n")
		}
	}
	return b.String()
}

type source struct {
	kind     string
	patterns []string
}

func sources() []source {
	s := []source{
		{"cron", []string{"/etc/crontab", "/etc/cron.d/*", "/etc/cron.hourly/*", "/etc/cron.daily/*", "/etc/cron.weekly/*", "/etc/cron.monthly/*",
			"/var/spool/cron/*", "/var/spool/cron/crontabs/*", "/etc/anacrontab"}},
		{"systemd", []string{"/etc/systemd/system/*.service", "/etc/systemd/system/*.timer", "/etc/systemd/system/*/*.service",
			"/etc/systemd/system/*/*.timer", "/usr/local/lib/systemd/system/*", "/etc/init.d/*"}},
		{"rc", []string{"/etc/rc.local", "/etc/rc.d/rc.local"}},
		{"preload", []string{"/etc/ld.so.preload"}},
		{"profil", []string{"/etc/profile", "/etc/profile.d/*", "/etc/bash.bashrc", "/etc/bashrc", "/etc/zsh/zshrc", "/etc/environment"}},
	}
	for _, h := range linuxfs.Homes() {
		s = append(s, source{"ssh", []string{h + "/.ssh/authorized_keys", h + "/.ssh/authorized_keys2"}},
			source{"profil", []string{h + "/.bashrc", h + "/.profile", h + "/.bash_profile", h + "/.bash_login", h + "/.zshrc", h + "/.config/autostart/*"}},
			source{"systemd", []string{h + "/.config/systemd/user/*.service", h + "/.config/systemd/user/*.timer"}})
	}
	return s
}

func archiveName(p string) string {
	return "persistance_linux" + strings.NewReplacer(" ", "_", ":", "_").Replace(p)
}

func (collector) Collect(ctx context.Context, out seal.Sink) error {
	since := collect.OptionsFrom(ctx).Since()
	var entries []Entry
	var evs []timeline.Event
	seen := map[string]bool{}
	for _, src := range sources() {
		for _, pat := range src.patterns {
			for _, p := range linuxfs.Glob(pat) {
				if seen[p] || ctx.Err() != nil {
					continue
				}
				seen[p] = true
				fi, err := linuxfs.Stat(p)
				if err != nil || fi.IsDir() {
					continue
				}
				e := Entry{Kind: src.kind, Path: p, Size: fi.Size(), Modified: fi.ModTime().UTC(), Marking: timeline.Info}
				b, err := linuxfs.ReadFile(p)
				if err != nil {
					e.Detail = "illisible : " + err.Error()
					entries = append(entries, e)
					continue
				}
				h := sha256.Sum256(b)
				e.SHA256 = hex.EncodeToString(h[:])
				if fi.Size() <= 4<<20 {
					e.Archived = archiveName(p)
					if err := out.CopyFrom(e.Archived, strings.NewReader(string(b))); err != nil {
						out.Log("copy", seal.ResultError, p+": "+err.Error())
						e.Archived = ""
					}
				}
				Assess(&e, string(b), since)
				entries = append(entries, e)
				evs = append(evs, timeline.Event{Time: e.Modified, Source: "persistance", Type: "persistance_" + e.Kind,
					Description: src.kind + " : " + p, Path: p, SHA256: e.SHA256, Marking: e.Marking, Reasons: e.Reasons,
					Reliability: "date de modification du fichier (modifiable)", Artifact: "persistance_linux/persistance.json"})
			}
		}
	}
	for _, l := range linuxfs.Lines("/proc/modules") {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		e := Entry{Kind: "module", Path: f[0], Detail: l, Marking: timeline.Info}
		if strings.Contains(l, "(O") || strings.Contains(l, "E)") {
			e.Marking, e.Reasons = timeline.ToCheck, []string{"module hors arbre ou non signé"}
		}
		entries = append(entries, e)
	}
	out.Timeline(evs...)
	return out.WriteJSON("persistance_linux/persistance.json", entries)
}
