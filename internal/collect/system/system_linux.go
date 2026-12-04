//go:build linux

package system

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"os/user"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/collect/linuxfs"
	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/timeline"
)

// LinuxSession is one utmp USER_PROCESS record (logged-in user).
type LinuxSession struct {
	User      string `json:"user"`
	Line      string `json:"line"`
	Host      string `json:"host,omitempty"`
	PID       int32  `json:"pid"`
	LogonTime string `json:"logon_time,omitempty"`
}

// ParseUtmp decodes glibc utmp records (384 bytes, amd64 and arm64).
func ParseUtmp(b []byte) []LinuxSession {
	const size = 384
	var out []LinuxSession
	cstr := func(x []byte) string {
		if i := strings.IndexByte(string(x), 0); i >= 0 {
			x = x[:i]
		}
		return string(x)
	}
	for off := 0; off+size <= len(b); off += size {
		r := b[off : off+size]
		if binary.LittleEndian.Uint16(r[0:2]) != 7 { // USER_PROCESS
			continue
		}
		s := LinuxSession{PID: int32(binary.LittleEndian.Uint32(r[4:8])), Line: cstr(r[8:40]), User: cstr(r[44:76]), Host: cstr(r[76:332])}
		if sec := binary.LittleEndian.Uint32(r[340:344]); sec != 0 {
			s.LogonTime = time.Unix(int64(sec), 0).UTC().Format(time.RFC3339)
		}
		out = append(out, s)
	}
	return out
}

func osRelease() (name, version string) {
	for _, l := range linuxfs.Lines("/etc/os-release") {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "PRETTY_NAME":
			name = v
		case "VERSION_ID":
			version = v
		}
	}
	return
}

func collectSystem(ctx context.Context, out seal.Sink) error {
	now := time.Now()
	info := Info{Arch: runtime.GOARCH, UTCTime: now.UTC().Format(time.RFC3339Nano), LocalTime: now.Format(time.RFC3339Nano),
		Extra: map[string]string{"os": "linux"}}
	info.Hostname = linuxfs.ReadString("/proc/sys/kernel/hostname")
	if info.Hostname == "" {
		info.Hostname, _ = os.Hostname()
	}
	info.Domain = linuxfs.ReadString("/proc/sys/kernel/domainname")
	if info.Domain == "(none)" {
		info.Domain = ""
	}
	info.ProductName, info.DisplayVersion = osRelease()
	info.Version = linuxfs.ReadString("/proc/sys/kernel/osrelease")
	info.Build = linuxfs.ReadString("/proc/sys/kernel/version")
	info.MachineSID = linuxfs.ReadString("/etc/machine-id") // machine identifier, not a SID
	zone, off := now.Zone()
	info.TimeZone = zone
	if tz := linuxfs.ReadString("/etc/timezone"); tz != "" {
		info.TimeZone = tz
	}
	info.TimeZoneBias = -off / 60
	if f := strings.Fields(linuxfs.ReadString("/proc/uptime")); len(f) > 0 {
		if up, err := strconv.ParseFloat(f[0], 64); err == nil {
			info.UptimeSeconds = up
			info.BootTime = now.Add(-time.Duration(up * float64(time.Second))).UTC().Format(time.RFC3339Nano)
		}
	}
	if u, err := user.Current(); err == nil {
		info.RunAs, info.RunAsSID = u.Username, "uid="+u.Uid
	}
	info.Elevated = os.Geteuid() == 0
	if !info.Elevated {
		out.Shared().AppendString(collect.KeyPartial, "collecte Linux sans root : processus d'autres utilisateurs, sockets et journaux partiellement illisibles")
	}
	for _, k := range []string{"/proc/sys/kernel/tainted", "/proc/sys/kernel/modules_disabled", "/proc/sys/kernel/randomize_va_space"} {
		info.Extra[strings.TrimPrefix(k, "/proc/sys/")] = linuxfs.ReadString(k)
	}
	if err := out.WriteJSON("systeme/systeme.json", info); err != nil {
		return err
	}
	out.Shared().Put(collect.KeyHost, seal.HostInfo{Hostname: info.Hostname, Domain: info.Domain, MachineSID: info.MachineSID,
		OS: strings.TrimSpace(info.ProductName + " (Linux " + info.Version + ")"), Build: info.Version, Arch: info.Arch,
		TimeZone: fmt.Sprintf("%s (UTC%+.1f h)", info.TimeZone, float64(off)/3600), UptimeSeconds: info.UptimeSeconds,
		BootTime: info.BootTime, RunAs: info.RunAs})

	var sessions []LinuxSession
	for _, p := range []string{"/run/utmp", "/var/run/utmp"} {
		if b, err := linuxfs.ReadFile(p); err == nil {
			sessions = ParseUtmp(b)
			break
		}
	}
	var evs []timeline.Event
	for _, s := range sessions {
		if t, err := time.Parse(time.RFC3339, s.LogonTime); err == nil {
			mk := timeline.Info
			var why []string
			if s.User == "root" && s.Host != "" {
				mk, why = timeline.ToCheck, []string{"session root ouverte à distance"}
			}
			evs = append(evs, timeline.Event{Time: t, Source: "systeme", Type: "ouverture_session",
				Description: fmt.Sprintf("%s sur %s depuis %s", s.User, s.Line, s.Host), User: s.User, PID: uint32(s.PID),
				Marking: mk, Reasons: why, Reliability: timeline.ReliabilityEvent, Artifact: "systeme/sessions.json"})
		}
	}
	out.Timeline(evs...)
	return out.WriteJSON("systeme/sessions.json", sessions)
}
