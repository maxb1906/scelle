//go:build linux

package network

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/collect/linuxfs"
	"github.com/maxb1906/scelle/internal/seal"
)

// procAddr decodes "0100007F:0035" (IPv4) or a 32-hex-digit IPv6 address,
// stored as host-order 32-bit words.
func procAddr(s string) (string, uint16, error) {
	h, p, ok := strings.Cut(s, ":")
	if !ok {
		return "", 0, fmt.Errorf("adresse %q", s)
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return "", 0, err
	}
	raw, err := hex.DecodeString(h)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return "", 0, fmt.Errorf("adresse %q", s)
	}
	ip := make(net.IP, len(raw))
	for w := 0; w < len(raw); w += 4 { // little-endian words
		ip[w], ip[w+1], ip[w+2], ip[w+3] = raw[w+3], raw[w+2], raw[w+1], raw[w]
	}
	return ip.String(), uint16(port), nil
}

// ParseProcNet parses /proc/net/{tcp,tcp6,udp,udp6}; inode → PID resolves owners.
func ParseProcNet(data, proto string, family int, owners map[string]uint32) []Conn {
	var out []Conn
	for i, l := range strings.Split(data, "\n") {
		f := strings.Fields(l)
		if i == 0 || len(f) < 10 {
			continue
		}
		la, lp, err1 := procAddr(f[1])
		ra, rp, err2 := procAddr(f[2])
		if err1 != nil || err2 != nil {
			continue
		}
		c := Conn{Proto: proto, Family: family, LocalAddr: la, LocalPort: lp, PID: owners[f[9]]}
		if proto == "tcp" {
			st, _ := strconv.ParseUint(f[3], 16, 8)
			c.State = linuxTCPState(uint32(st))
			c.RemoteAddr, c.RemotePort = ra, rp
		} else if rp != 0 {
			c.RemoteAddr, c.RemotePort = ra, rp
		}
		out = append(out, c)
	}
	return out
}

var linuxStates = []string{"", "ESTABLISHED", "SYN_SENT", "SYN_RCVD", "FIN_WAIT1", "FIN_WAIT2", "TIME_WAIT", "CLOSED", "CLOSE_WAIT", "LAST_ACK", "LISTEN", "CLOSING"}

func linuxTCPState(s uint32) string {
	if int(s) < len(linuxStates) && s > 0 {
		return linuxStates[s]
	}
	return "UNKNOWN"
}

// socketOwners maps socket inodes to PIDs (and PIDs to names) via /proc/<pid>/fd.
func socketOwners() (map[string]uint32, map[uint32]string, int) {
	owners, names := map[string]uint32{}, map[uint32]string{}
	denied := 0
	for _, d := range linuxfs.Glob("/proc/[0-9]*") {
		pid64, err := strconv.ParseUint(d[len("/proc/"):], 10, 32)
		if err != nil {
			continue
		}
		pid := uint32(pid64)
		names[pid] = linuxfs.ReadString(d + "/comm")
		fds := linuxfs.Glob(d + "/fd/*")
		if len(fds) == 0 {
			if _, err := linuxfs.Stat(d + "/fd"); err == nil {
				denied++
			}
		}
		for _, fd := range fds {
			if t, err := linuxfs.Readlink(fd); err == nil && strings.HasPrefix(t, "socket:[") {
				owners[strings.TrimSuffix(strings.TrimPrefix(t, "socket:["), "]")] = pid
			}
		}
	}
	return owners, names, denied
}

// ARPEntry is one /proc/net/arp line.
type ARPEntry struct {
	IP        string `json:"ip"`
	MAC       string `json:"mac"`
	Flags     string `json:"flags"`
	Interface string `json:"interface"`
}

// Route is one /proc/net/route line (IPv4).
type Route struct {
	Interface   string `json:"interface"`
	Destination string `json:"destination"`
	Gateway     string `json:"gateway"`
	Mask        string `json:"mask"`
	Metric      string `json:"metric"`
}

func hexIPv4(s string) string {
	a, _, err := procAddr(s + ":0")
	if err != nil {
		return s
	}
	return a
}

func collectNetwork(ctx context.Context, out seal.Sink) error {
	owners, names, denied := socketOwners()
	if denied > 0 {
		out.Log("socket_owners", seal.ResultInfo, fmt.Sprintf("%d processes with unreadable fd table (not root)", denied))
	}
	var all []Conn
	for _, s := range []struct {
		file, proto string
		fam         int
	}{{"tcp", "tcp", 2}, {"tcp6", "tcp", 23}, {"udp", "udp", 2}, {"udp6", "udp", 23}} {
		b, err := linuxfs.ReadFile("/proc/net/" + s.file)
		if err != nil {
			out.Log("socket_table", seal.ResultError, err.Error())
			continue
		}
		all = append(all, ParseProcNet(string(b), s.proto, s.fam, owners)...)
	}
	byPID := map[uint32][]string{}
	for i := range all {
		c := &all[i]
		c.Process = names[c.PID]
		if c.Proto == "tcp" && c.State != "LISTEN" && c.RemoteAddr != "" && !isLocal(c.RemoteAddr) {
			byPID[c.PID] = append(byPID[c.PID], net.JoinHostPort(c.RemoteAddr, fmt.Sprint(c.RemotePort)))
		}
	}
	out.Shared().Put(collect.KeyConnections, byPID)
	if err := out.WriteJSON("reseau/connexions.json", all); err != nil {
		return err
	}
	var arp []ARPEntry
	for i, l := range linuxfs.Lines("/proc/net/arp") {
		if f := strings.Fields(l); i > 0 && len(f) >= 6 {
			arp = append(arp, ARPEntry{IP: f[0], Flags: f[2], MAC: f[3], Interface: f[5]})
		}
	}
	out.WriteJSON("reseau/arp.json", arp)
	var routes []Route
	for i, l := range linuxfs.Lines("/proc/net/route") {
		if f := strings.Fields(l); i > 0 && len(f) >= 8 {
			routes = append(routes, Route{Interface: f[0], Destination: hexIPv4(f[1]), Gateway: hexIPv4(f[2]), Metric: f[6], Mask: hexIPv4(f[7])})
		}
	}
	out.WriteJSON("reseau/routes.json", routes)
	if linuxfs.Root() == "" {
		if ifs, err := net.Interfaces(); err == nil {
			type iface struct {
				Name  string   `json:"name"`
				MAC   string   `json:"mac,omitempty"`
				Flags string   `json:"flags"`
				Addrs []string `json:"addresses,omitempty"`
			}
			var l []iface
			for _, i := range ifs {
				x := iface{Name: i.Name, MAC: i.HardwareAddr.String(), Flags: i.Flags.String()}
				if as, err := i.Addrs(); err == nil {
					for _, a := range as {
						x.Addrs = append(x.Addrs, a.String())
					}
				}
				l = append(l, x)
			}
			out.WriteJSON("reseau/interfaces.json", l)
		}
	}
	for _, f := range []string{"/etc/hosts", "/etc/resolv.conf", "/etc/nsswitch.conf"} {
		if err := out.CopyFile("reseau/"+strings.TrimPrefix(f, "/etc/"), linuxfs.P(f)); err != nil {
			out.Log("copy", seal.ResultError, f+": "+err.Error())
		}
	}
	return nil
}
