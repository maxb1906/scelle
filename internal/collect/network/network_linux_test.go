//go:build linux

package network

import (
	"context"
	"testing"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/collect/collecttest"
	"github.com/maxb1906/scelle/internal/collect/linuxfs"
)

const tcp = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1111 1 0 100 0 0 10 0
   1: 0100A8C0:D431 0A0A0A0A:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 2222 1 0 20 4 30 10 -1
`
const tcp6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3333 1 0 100 0 0 10 0
`

func TestLinuxNetwork(t *testing.T) {
	root := t.TempDir()
	t.Setenv("SCELLE_PROCROOT", root)
	if err := linuxfs.Fixture(root, map[string]string{
		"/proc/net/tcp": tcp, "/proc/net/tcp6": tcp6, "/proc/net/udp": "h\n", "/proc/net/udp6": "h\n",
		"/proc/net/arp":   "IP address HW type Flags HW address Mask Device\n192.168.0.1 0x1 0x2 aa:bb:cc:dd:ee:ff * eth0\n",
		"/proc/net/route": "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\neth0 00000000 0100A8C0 0003 0 0 100 00000000 0 0 0\n",
		"/proc/42/comm":   "curl\n", "/proc/42/fd/3": "->socket:[2222]", "/proc/42/fd/1": "->/dev/null",
		"/etc/hosts": "127.0.0.1 localhost\n", "/etc/resolv.conf": "nameserver 1.1.1.1\n",
	}); err != nil {
		t.Fatal(err)
	}
	s := collecttest.New()
	if err := collectNetwork(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	var cs []Conn
	s.JSON("reseau/connexions.json", &cs)
	if len(cs) != 3 {
		t.Fatalf("%+v", cs)
	}
	if cs[0].LocalPort != 22 || cs[0].State != "LISTEN" || cs[1].LocalAddr != "192.168.0.1" || cs[1].RemoteAddr != "10.10.10.10" ||
		cs[1].RemotePort != 443 || cs[1].PID != 42 || cs[1].Process != "curl" || cs[2].LocalAddr != "::1" || cs[2].LocalPort != 631 {
		t.Fatalf("%+v", cs)
	}
	v, _ := s.Shared().Get(collect.KeyConnections)
	if v.(map[uint32][]string)[42][0] != "10.10.10.10:443" {
		t.Fatal(v)
	}
	var routes []Route
	s.JSON("reseau/routes.json", &routes)
	if routes[0].Gateway != "192.168.0.1" {
		t.Fatal(routes)
	}
	if string(s.Files["reseau/resolv.conf"]) == "" {
		t.Fatal("resolv.conf")
	}
}
