//go:build windows

package network

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/timeline"
	"github.com/maxb1906/scelle/internal/win"
)

var (
	iphlpapi                = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = iphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = iphlpapi.NewProc("GetExtendedUdpTable")
	procGetIpNetTable2      = iphlpapi.NewProc("GetIpNetTable2")
	procGetIpForwardTable2  = iphlpapi.NewProc("GetIpForwardTable2")
	procFreeMibTable        = iphlpapi.NewProc("FreeMibTable")
)

const (
	tcpTableOwnerPIDAll    = 5
	tcpTableOwnerModuleAll = 8
	udpTableOwnerPID       = 1
	afInet                 = 2
	afInet6                = 23
)

func extendedTable(proc *windows.LazyProc, af, class uint32) ([]byte, error) {
	size := uint32(64 << 10)
	for i := 0; i < 6; i++ {
		buf := make([]byte, size)
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(af), uintptr(class), 0)
		switch r {
		case 0:
			return buf[:size], nil
		case 122: // ERROR_INSUFFICIENT_BUFFER
			size += 16 << 10
			continue
		default:
			return nil, fmt.Errorf("%s: error %d", proc.Name, r)
		}
	}
	return nil, fmt.Errorf("%s: table keeps growing", proc.Name)
}

func ip4(b []byte) string  { return net.IP(append([]byte(nil), b[:4]...)).String() }
func ip6(b []byte) string  { return net.IP(append([]byte(nil), b[:16]...)).String() }
func port(b []byte) uint16 { return uint16(b[0])<<8 | uint16(b[1]) }

type rowSpec struct {
	header, size int
}

func rows(buf []byte, spec rowSpec) [][]byte {
	if len(buf) < 4 {
		return nil
	}
	n := int(binary.LittleEndian.Uint32(buf))
	if spec.header+n*spec.size > len(buf) {
		return nil
	}
	out := make([][]byte, n)
	for i := 0; i < n; i++ {
		out[i] = buf[spec.header+i*spec.size : spec.header+(i+1)*spec.size]
	}
	return out
}

func tcpConns(af uint32) ([]Conn, error) {
	buf, err := extendedTable(procGetExtendedTcpTable, af, tcpTableOwnerPIDAll)
	if err != nil {
		return nil, err
	}
	var out []Conn
	if af == afInet {
		for _, r := range rows(buf, rowSpec{4, 24}) {
			le := binary.LittleEndian
			c := Conn{Proto: "tcp", Family: 4, State: TCPState(le.Uint32(r)), LocalAddr: ip4(r[4:]), LocalPort: port(r[8:]),
				RemoteAddr: ip4(r[12:]), RemotePort: port(r[16:]), PID: le.Uint32(r[20:])}
			out = append(out, c)
		}
	} else {
		for _, r := range rows(buf, rowSpec{4, 56}) {
			le := binary.LittleEndian
			c := Conn{Proto: "tcp", Family: 6, LocalAddr: ip6(r), LocalPort: port(r[20:]), RemoteAddr: ip6(r[24:]),
				RemotePort: port(r[44:]), State: TCPState(le.Uint32(r[48:])), PID: le.Uint32(r[52:])}
			out = append(out, c)
		}
	}
	// Best effort: connection creation timestamps from the owner-module table.
	if mb, err := extendedTable(procGetExtendedTcpTable, af, tcpTableOwnerModuleAll); err == nil {
		ts := map[string]time.Time{}
		if af == afInet {
			for _, r := range rows(mb, rowSpec{8, 160}) {
				k := fmt.Sprintf("%s:%d-%s:%d-%d", ip4(r[4:]), port(r[8:]), ip4(r[12:]), port(r[16:]), binary.LittleEndian.Uint32(r[20:]))
				ts[k] = win.FiletimeToTime(binary.LittleEndian.Uint64(r[24:]))
			}
		} else {
			for _, r := range rows(mb, rowSpec{8, 192}) {
				k := fmt.Sprintf("%s:%d-%s:%d-%d", ip6(r), port(r[20:]), ip6(r[24:]), port(r[44:]), binary.LittleEndian.Uint32(r[52:]))
				ts[k] = win.FiletimeToTime(binary.LittleEndian.Uint64(r[56:]))
			}
		}
		for i, c := range out {
			k := fmt.Sprintf("%s:%d-%s:%d-%d", c.LocalAddr, c.LocalPort, c.RemoteAddr, c.RemotePort, c.PID)
			if t, ok := ts[k]; ok && win.PlausibleTime(t) {
				out[i].CreatedAt = t.Format(time.RFC3339Nano)
			}
		}
	}
	return out, nil
}

func udpConns(af uint32) ([]Conn, error) {
	buf, err := extendedTable(procGetExtendedUdpTable, af, udpTableOwnerPID)
	if err != nil {
		return nil, err
	}
	var out []Conn
	le := binary.LittleEndian
	if af == afInet {
		for _, r := range rows(buf, rowSpec{4, 12}) {
			out = append(out, Conn{Proto: "udp", Family: 4, LocalAddr: ip4(r), LocalPort: port(r[4:]), PID: le.Uint32(r[8:])})
		}
	} else {
		for _, r := range rows(buf, rowSpec{4, 28}) {
			out = append(out, Conn{Proto: "udp", Family: 6, LocalAddr: ip6(r), LocalPort: port(r[20:]), PID: le.Uint32(r[24:])})
		}
	}
	return out, nil
}

// processNames takes a Toolhelp snapshot (no process handle is opened).
func processNames() map[uint32]string {
	out := map[uint32]string{}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return out
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		out[e.ProcessID] = windows.UTF16ToString(e.ExeFile[:])
	}
	return out
}

func sockaddrInet(b []byte) string {
	switch binary.LittleEndian.Uint16(b) {
	case afInet:
		return ip4(b[4:])
	case afInet6:
		return ip6(b[8:])
	}
	return ""
}

// Neighbor is an ARP / NDP cache entry.
type Neighbor struct {
	Address   string `json:"address"`
	MAC       string `json:"mac"`
	Interface uint32 `json:"interface_index"`
	State     string `json:"state"`
}

var neighborStates = []string{"Unreachable", "Incomplete", "Probe", "Delay", "Stale", "Reachable", "Permanent"}

func neighbors() ([]Neighbor, error) {
	var tbl *byte
	if r, _, _ := procGetIpNetTable2.Call(0, uintptr(unsafe.Pointer(&tbl))); r != 0 || tbl == nil {
		return nil, fmt.Errorf("GetIpNetTable2: error %d", r)
	}
	defer procFreeMibTable.Call(uintptr(unsafe.Pointer(tbl)))
	n := *(*uint32)(unsafe.Pointer(tbl))
	const rowSize, hdr = 88, 8
	buf := unsafe.Slice(tbl, hdr+int(n)*rowSize)
	var out []Neighbor
	for i := 0; i < int(n); i++ {
		r := buf[hdr+i*rowSize : hdr+(i+1)*rowSize]
		l := binary.LittleEndian.Uint32(r[72:])
		if l > 32 {
			l = 32
		}
		mac := net.HardwareAddr(append([]byte(nil), r[40:40+l]...)).String()
		st := binary.LittleEndian.Uint32(r[76:])
		ns := fmt.Sprint(st)
		if int(st) < len(neighborStates) {
			ns = neighborStates[st]
		}
		out = append(out, Neighbor{Address: sockaddrInet(r), MAC: mac, Interface: binary.LittleEndian.Uint32(r[28:]), State: ns})
	}
	return out, nil
}

// Route is one forwarding entry.
type Route struct {
	Destination string `json:"destination"`
	NextHop     string `json:"next_hop"`
	Interface   uint32 `json:"interface_index"`
	Metric      uint32 `json:"metric"`
	Protocol    uint32 `json:"protocol"`
}

func routes() ([]Route, error) {
	var tbl *byte
	if r, _, _ := procGetIpForwardTable2.Call(0, uintptr(unsafe.Pointer(&tbl))); r != 0 || tbl == nil {
		return nil, fmt.Errorf("GetIpForwardTable2: error %d", r)
	}
	defer procFreeMibTable.Call(uintptr(unsafe.Pointer(tbl)))
	n := *(*uint32)(unsafe.Pointer(tbl))
	const rowSize, hdr = 104, 8
	buf := unsafe.Slice(tbl, hdr+int(n)*rowSize)
	var out []Route
	le := binary.LittleEndian
	for i := 0; i < int(n); i++ {
		r := buf[hdr+i*rowSize : hdr+(i+1)*rowSize]
		out = append(out, Route{
			Destination: fmt.Sprintf("%s/%d", sockaddrInet(r[12:]), r[40]),
			NextHop:     sockaddrInet(r[44:]), Interface: le.Uint32(r[8:]), Metric: le.Uint32(r[84:]), Protocol: le.Uint32(r[88:]),
		})
	}
	return out, nil
}

// Interface is a network adapter.
type Interface struct {
	Index       uint32   `json:"index"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	MAC         string   `json:"mac,omitempty"`
	Status      string   `json:"status"`
	Addresses   []string `json:"addresses,omitempty"`
	Gateways    []string `json:"gateways,omitempty"`
	DNSServers  []string `json:"dns_servers,omitempty"`
	DNSSuffix   string   `json:"dns_suffix,omitempty"`
	DHCP        bool     `json:"dhcp"`
}

func interfaces() ([]Interface, error) {
	size := uint32(32 << 10)
	var buf []byte
	for i := 0; i < 5; i++ {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, 0x80|0x10 /*INCLUDE_GATEWAYS|INCLUDE_PREFIX*/, 0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW {
			return nil, err
		}
		buf = nil
	}
	if buf == nil {
		return nil, fmt.Errorf("GetAdaptersAddresses: buffer")
	}
	var out []Interface
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
		it := Interface{Index: a.IfIndex, Name: windows.UTF16PtrToString(a.FriendlyName),
			Description: windows.UTF16PtrToString(a.Description), DNSSuffix: windows.UTF16PtrToString(a.DnsSuffix),
			DHCP: a.Flags&0x4 != 0}
		if a.PhysicalAddressLength > 0 {
			it.MAC = net.HardwareAddr(a.PhysicalAddress[:a.PhysicalAddressLength]).String()
		}
		it.Status = map[uint32]string{1: "up", 2: "down", 3: "testing", 4: "unknown", 5: "dormant", 6: "not present", 7: "lower layer down"}[a.OperStatus]
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			it.Addresses = append(it.Addresses, fmt.Sprintf("%s/%d", u.Address.IP(), u.OnLinkPrefixLength))
		}
		for g := a.FirstGatewayAddress; g != nil; g = g.Next {
			it.Gateways = append(it.Gateways, g.Address.IP().String())
		}
		for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
			it.DNSServers = append(it.DNSServers, d.Address.IP().String())
		}
		out = append(out, it)
	}
	return out, nil
}

func isLocal(addr string) bool {
	ip := net.ParseIP(addr)
	return ip == nil || ip.IsLoopback() || ip.IsUnspecified()
}

func collectNetwork(ctx context.Context, out seal.Sink) error {
	names := processNames()
	var all []Conn
	for _, f := range []func() ([]Conn, error){
		func() ([]Conn, error) { return tcpConns(afInet) },
		func() ([]Conn, error) { return tcpConns(afInet6) },
		func() ([]Conn, error) { return udpConns(afInet) },
		func() ([]Conn, error) { return udpConns(afInet6) },
	} {
		c, err := f()
		if err != nil {
			out.Log("socket_table", seal.ResultError, err.Error())
			continue
		}
		all = append(all, c...)
	}
	byPID := map[uint32][]string{}
	var evs []timeline.Event
	for i := range all {
		c := &all[i]
		c.Process = names[c.PID]
		if c.Proto == "tcp" && c.State != "LISTEN" && !isLocal(c.RemoteAddr) {
			ep := net.JoinHostPort(c.RemoteAddr, fmt.Sprint(c.RemotePort))
			byPID[c.PID] = append(byPID[c.PID], ep)
			if t, err := time.Parse(time.RFC3339Nano, c.CreatedAt); err == nil {
				evs = append(evs, timeline.Event{Time: t, Source: "reseau", Type: "connexion_tcp",
					Description: fmt.Sprintf("%s → %s (%s)", c.Process, ep, c.State), PID: c.PID,
					Reliability: "heure d'ouverture de la connexion (pile TCP)", Artifact: "reseau/connexions.json"})
			}
		}
	}
	out.Shared().Put(collect.KeyConnections, byPID)
	if err := out.WriteJSON("reseau/connexions.json", all); err != nil {
		return err
	}
	out.Timeline(evs...)
	if n, err := neighbors(); err == nil {
		out.WriteJSON("reseau/arp.json", n)
	} else {
		out.Log("arp", seal.ResultError, err.Error())
	}
	if r, err := routes(); err == nil {
		out.WriteJSON("reseau/routes.json", r)
	} else {
		out.Log("routes", seal.ResultError, err.Error())
	}
	if it, err := interfaces(); err == nil {
		out.WriteJSON("reseau/interfaces.json", it)
	} else {
		out.Log("interfaces", seal.ResultError, err.Error())
	}
	// Proxy / hosts file are often tampered with.
	sysroot, _ := windows.GetSystemDirectory()
	hosts := strings.TrimRight(sysroot, `\`) + `\drivers\etc\hosts`
	if err := out.CopyFile("reseau/hosts", hosts); err != nil {
		out.Log("hosts", seal.ResultError, err.Error())
	}
	return ctx.Err()
}
