//go:build linux

package process

import (
	"context"
	"fmt"
	"os/user"
	"strconv"
	"strings"
	"time"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/collect/fileinfo"
	"github.com/maxb1906/scelle/internal/collect/linuxfs"
	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/timeline"
)

// clockTicks is USER_HZ, 100 on every mainstream Linux architecture.
const clockTicks = 100

// ParseStat extracts PPID and start time (ticks since boot) from
// /proc/<pid>/stat; the command name may contain spaces and parentheses.
func ParseStat(s string) (ppid uint32, start uint64, threads uint32, ok bool) {
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0, 0, 0, false
	}
	f := strings.Fields(s[i+1:])
	// f[0]=state f[1]=ppid … f[17]=num_threads f[19]=starttime
	if len(f) < 20 {
		return 0, 0, 0, false
	}
	p, err1 := strconv.ParseUint(f[1], 10, 32)
	st, err2 := strconv.ParseUint(f[19], 10, 64)
	th, _ := strconv.ParseUint(f[17], 10, 32)
	return uint32(p), st, uint32(th), err1 == nil && err2 == nil
}

func bootTime() time.Time {
	for _, l := range linuxfs.Lines("/proc/stat") {
		if strings.HasPrefix(l, "btime ") {
			if v, err := strconv.ParseInt(strings.TrimSpace(l[6:]), 10, 64); err == nil {
				return time.Unix(v, 0).UTC()
			}
		}
	}
	return time.Time{}
}

func statusUID(status string) string {
	for _, l := range strings.Split(status, "\n") {
		if strings.HasPrefix(l, "Uid:") {
			if f := strings.Fields(l[4:]); len(f) > 0 {
				return f[0]
			}
		}
	}
	return ""
}

var userCache = map[string]string{}

func userName(uid string) string {
	if n, ok := userCache[uid]; ok {
		return n
	}
	n := ""
	if linuxfs.Root() == "" {
		if u, err := user.LookupId(uid); err == nil {
			n = u.Username
		}
	} else {
		for _, l := range linuxfs.Lines("/etc/passwd") {
			if f := strings.Split(l, ":"); len(f) > 2 && f[2] == uid {
				n = f[0]
			}
		}
	}
	userCache[uid] = n
	return n
}

// linuxReasons applies Linux heuristics to a process.
func linuxReasons(p *Proc) {
	add := func(m timeline.Marking, why string) {
		p.Marking = timeline.Max(p.Marking, m)
		p.Reasons = append(p.Reasons, why)
	}
	if p.ImageDeleted {
		add(timeline.Suspicious, "exécutable supprimé du disque pendant que le processus tourne")
	}
	if linuxfs.SuspiciousDir(p.Path) {
		add(timeline.Suspicious, "exécutable lancé depuis un dossier temporaire ("+p.Path+")")
	}
	cl := strings.ToLower(p.CommandLine)
	if (strings.Contains(cl, "curl ") || strings.Contains(cl, "wget ")) && (strings.Contains(cl, "| sh") || strings.Contains(cl, "|sh") || strings.Contains(cl, "| bash")) {
		add(timeline.Suspicious, "téléchargement exécuté directement par un shell")
	}
	if strings.Contains(cl, "/dev/tcp/") || strings.Contains(cl, "nc -e") || strings.Contains(cl, "ncat -e") {
		add(timeline.Suspicious, "shell inversé probable")
	}
	if p.Name != "" && p.Path != "" && !strings.HasPrefix(p.Path, "/") {
		add(timeline.ToCheck, "chemin d'image inhabituel")
	}
	if len(p.Network) > 0 && (p.Name == "sh" || p.Name == "bash" || p.Name == "dash") {
		add(timeline.Suspicious, "shell avec connexion réseau sortante")
	}
}

func collectProcesses(ctx context.Context, out seal.Sink) error {
	boot := bootTime()
	var ps []Proc
	for _, d := range linuxfs.Glob("/proc/[0-9]*") {
		if ctx.Err() != nil {
			break
		}
		pid64, err := strconv.ParseUint(d[len("/proc/"):], 10, 32)
		if err != nil {
			continue
		}
		stat := linuxfs.ReadString(d + "/stat")
		if stat == "" {
			continue // exited
		}
		p := Proc{PID: uint32(pid64), Name: linuxfs.ReadString(d + "/comm")}
		var start uint64
		var ok bool
		if p.PPID, start, p.Threads, ok = ParseStat(stat); ok && !boot.IsZero() {
			p.Created = boot.Add(time.Duration(start) * time.Second / clockTicks)
		}
		if b, err := linuxfs.ReadFile(d + "/cmdline"); err == nil {
			p.CommandLine = strings.TrimSpace(strings.ReplaceAll(string(b), "\x00", " "))
		}
		if uid := statusUID(linuxfs.ReadString(d + "/status")); uid != "" {
			p.UserSID, p.User = "uid="+uid, userName(uid)
		}
		if exe, err := linuxfs.Readlink(d + "/exe"); err == nil {
			if strings.HasSuffix(exe, " (deleted)") {
				p.ImageDeleted = true
				exe = strings.TrimSuffix(exe, " (deleted)")
			}
			p.Path = exe
			// /proc/<pid>/exe stays readable even when the file was deleted.
			if inf := fileinfo.Hash(linuxfs.P(d + "/exe")); inf.SHA256 != "" {
				p.SHA256 = inf.SHA256
			}
		} else if p.CommandLine != "" {
			p.Note = "image illisible (droits ou thread noyau)"
		}
		ps = append(ps, p)
	}
	LinkParents(ps)
	var conns map[uint32][]string
	if v, ok := out.Shared().Get(collect.KeyConnections); ok {
		conns, _ = v.(map[uint32][]string)
	}
	var evs []timeline.Event
	for i := range ps {
		p := &ps[i]
		p.Network = conns[p.PID]
		p.Marking = timeline.Info
		linuxReasons(p)
		if p.Created.IsZero() {
			continue
		}
		desc := fmt.Sprintf("%s (PID %d)", p.Name, p.PID)
		if p.ParentAlive {
			desc += fmt.Sprintf(" ← %s (PID %d)", p.ParentName, p.PPID)
		}
		if p.CommandLine != "" {
			desc += " : " + p.CommandLine
		}
		evs = append(evs, timeline.Event{Time: p.Created, Source: "processus", Type: "creation_processus", Description: desc,
			User: p.User, PID: p.PID, Path: p.Path, SHA256: p.SHA256, Marking: p.Marking, Reasons: p.Reasons,
			Reliability: timeline.ReliabilityCreation, Artifact: "processus/processus.json"})
	}
	out.Timeline(evs...)
	if err := out.WriteJSON("processus/processus.json", ps); err != nil {
		return err
	}
	w, err := out.Create("processus/arbre.txt")
	if err == nil {
		w.Write([]byte(Tree(ps)))
		w.Close()
	}
	return nil
}
