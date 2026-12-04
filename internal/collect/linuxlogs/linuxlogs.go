//go:build linux

package linuxlogs

import (
	"context"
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

func (collector) Name() string     { return "journaux_linux" }
func (collector) Volatility() int  { return collect.TierLogs }
func (collector) NeedsAdmin() bool { return false }

// maxCopy bounds one copied log (bytes).
const maxCopy = 512 << 20

var (
	accepted = regexp.MustCompile(`sshd\[(\d+)\]: Accepted (\S+) for (\S+) from (\S+)`)
	failed   = regexp.MustCompile(`sshd\[(\d+)\]: Failed (\S+) for (invalid user )?(\S+) from (\S+)`)
	sudo     = regexp.MustCompile(`sudo(?:\[\d+\])?:\s+(\S+) : .*COMMAND=(.*)$`)
	useradd  = regexp.MustCompile(`(useradd|usermod|groupadd|passwd)\[\d+\]: (.*)$`)
)

// ParseTime reads an RFC 3339 (rsyslog high precision) or classic BSD
// syslog timestamp ("Dec  3 10:00:01", year taken from ref, local time).
func ParseTime(line string, ref time.Time) (time.Time, string, bool) {
	if f := strings.SplitN(line, " ", 2); len(f) == 2 {
		if t, err := time.Parse(time.RFC3339Nano, f[0]); err == nil {
			return t.UTC(), f[1], true
		}
	}
	if len(line) < 16 {
		return time.Time{}, "", false
	}
	t, err := time.ParseInLocation("Jan _2 15:04:05", line[:15], time.Local)
	if err != nil {
		return time.Time{}, "", false
	}
	t = t.AddDate(ref.Year(), 0, 0)
	if t.After(ref.Add(24 * time.Hour)) { // December line read in January
		t = t.AddDate(-1, 0, 0)
	}
	return t.UTC(), line[16:], true
}

// AuthEvents extracts authentication events within [since, ∞).
func AuthEvents(lines []string, ref, since time.Time, artefact string) []timeline.Event {
	var evs []timeline.Event
	failures := map[string]int{}
	for _, l := range lines {
		t, rest, ok := ParseTime(l, ref)
		if !ok || (!since.IsZero() && t.Before(since)) {
			continue
		}
		ev := timeline.Event{Time: t, Source: "journaux", Reliability: timeline.ReliabilityEvent, Artifact: artefact, Marking: timeline.Info}
		switch {
		case accepted.MatchString(rest):
			m := accepted.FindStringSubmatch(rest)
			ev.Type, ev.User = "connexion_ssh", m[3]
			ev.Description = "SSH accepté (" + m[2] + ") pour " + m[3] + " depuis " + m[4]
			if m[3] == "root" {
				ev.Marking, ev.Reasons = timeline.ToCheck, []string{"connexion root directe"}
			}
			if failures[m[4]] >= 5 {
				ev.Marking, ev.Reasons = timeline.Suspicious, append(ev.Reasons, "succès après de nombreux échecs depuis la même adresse")
			}
		case failed.MatchString(rest):
			m := failed.FindStringSubmatch(rest)
			failures[m[5]]++
			if failures[m[5]] != 1 && failures[m[5]]%20 != 0 {
				continue // first failure and every 20th only
			}
			ev.Type, ev.User = "echec_ssh", m[4]
			ev.Description = "échec SSH pour " + m[3] + m[4] + " depuis " + m[5]
			if failures[m[5]] >= 20 {
				ev.Marking, ev.Reasons = timeline.ToCheck, []string{"force brute probable"}
			}
		case sudo.MatchString(rest):
			m := sudo.FindStringSubmatch(rest)
			ev.Type, ev.User, ev.Description = "sudo", m[1], "sudo par "+m[1]+" : "+m[2]
		case useradd.MatchString(rest):
			m := useradd.FindStringSubmatch(rest)
			ev.Type, ev.Description = "compte", m[1]+" : "+m[2]
			ev.Marking, ev.Reasons = timeline.ToCheck, []string{"modification de compte"}
		default:
			continue
		}
		evs = append(evs, ev)
	}
	return evs
}

func (collector) Collect(ctx context.Context, out seal.Sink) error {
	o := collect.OptionsFrom(ctx)
	ref := o.Start
	if ref.IsZero() {
		ref = time.Now()
	}
	copied := 0
	for _, pat := range []string{"/var/log/auth.log", "/var/log/auth.log.1", "/var/log/secure", "/var/log/secure-*",
		"/var/log/syslog", "/var/log/syslog.1", "/var/log/messages", "/var/log/messages-*", "/var/log/kern.log", "/var/log/audit/audit.log",
		"/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog"} {
		for _, p := range linuxfs.Glob(pat) {
			fi, err := linuxfs.Stat(p)
			if err != nil || fi.IsDir() {
				continue
			}
			if fi.Size() > maxCopy {
				out.Log("copy", seal.ResultSkipped, p+" larger than 512 MB")
				continue
			}
			name := "journaux_linux" + p
			if err := out.CopyFile(name, linuxfs.P(p)); err != nil {
				out.Log("copy", seal.ResultError, p+": "+err.Error())
				if strings.Contains(err.Error(), "permission") {
					out.Shared().AppendString(collect.KeyPartial, "journaux Linux illisibles sans root ("+p+")")
				}
				continue
			}
			copied++
			if strings.Contains(p, "auth") || strings.Contains(p, "secure") {
				out.Timeline(AuthEvents(linuxfs.Lines(p), ref, o.Since(), name)...)
			}
		}
	}
	if fi, err := linuxfs.Stat("/var/log/journal"); err == nil && fi.IsDir() {
		out.Log("journald", seal.ResultSkipped, "binary journald files are not exported in v1 (run journalctl -o export separately)")
		out.Shared().AppendString(collect.KeyPartial, "journal systemd (journald) binaire non exporté en v1")
	}
	for _, h := range linuxfs.Homes() {
		for _, f := range []string{".bash_history", ".zsh_history", ".python_history", ".mysql_history", ".lesshst", ".viminfo"} {
			p := h + "/" + f
			if fi, err := linuxfs.Stat(p); err == nil && !fi.IsDir() && fi.Size() <= maxCopy {
				if err := out.CopyFile("historiques"+p, linuxfs.P(p)); err == nil {
					copied++
				}
			}
		}
	}
	if copied == 0 {
		return collect.ErrSkipped
	}
	return nil
}
