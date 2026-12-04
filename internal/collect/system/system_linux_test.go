//go:build linux

package system

import (
	"context"
	"encoding/binary"
	"testing"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/collect/collecttest"
	"github.com/maxb1906/scelle/internal/collect/linuxfs"
)

func utmpRecord(typ uint16, pid uint32, line, user, host string, sec uint32) []byte {
	r := make([]byte, 384)
	binary.LittleEndian.PutUint16(r[0:], typ)
	binary.LittleEndian.PutUint32(r[4:], pid)
	copy(r[8:40], line)
	copy(r[44:76], user)
	copy(r[76:332], host)
	binary.LittleEndian.PutUint32(r[340:], sec)
	return r
}

func TestLinuxSystem(t *testing.T) {
	root := t.TempDir()
	t.Setenv("SCELLE_PROCROOT", root)
	utmp := append(utmpRecord(2, 0, "~", "reboot", "", 1764750000), utmpRecord(7, 999, "pts/0", "root", "203.0.113.5", 1764756000)...)
	linuxfs.Fixture(root, map[string]string{
		"/proc/sys/kernel/hostname": "srv-web\n", "/proc/sys/kernel/osrelease": "6.8.0-45-generic\n",
		"/proc/uptime": "3600.50 7000.00\n", "/etc/os-release": "NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nVERSION_ID=\"24.04\"\n",
		"/etc/machine-id": "0123456789abcdef\n", "/run/utmp": string(utmp),
	})
	s := collecttest.New()
	if err := collectSystem(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	var info Info
	s.JSON("systeme/systeme.json", &info)
	if info.Hostname != "srv-web" || info.ProductName != "Ubuntu 24.04.1 LTS" || info.Version != "6.8.0-45-generic" || info.UptimeSeconds != 3600.5 {
		t.Fatalf("%+v", info)
	}
	h, ok := collect.HostFrom(s.Shared())
	if !ok || h.Hostname != "srv-web" {
		t.Fatal(h)
	}
	var ss []LinuxSession
	s.JSON("systeme/sessions.json", &ss)
	if len(ss) != 1 || ss[0].User != "root" || ss[0].Host != "203.0.113.5" || len(s.Events) != 1 || s.Events[0].Marking != "a_verifier" {
		t.Fatalf("%+v %+v", ss, s.Events)
	}
}
