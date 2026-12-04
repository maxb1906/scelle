// Package network collects TCP/UDP endpoints with their owning PID, the ARP
// (neighbour) table, routes and interfaces.
package network

import (
	"context"
	"net"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/seal"
)

type collector struct{}

func init() { collect.Register(collector{}) }

func (collector) Name() string     { return "reseau" }
func (collector) Volatility() int  { return collect.TierNetwork }
func (collector) NeedsAdmin() bool { return false }

func (collector) Collect(ctx context.Context, out seal.Sink) error { return collectNetwork(ctx, out) }

// Conn is one socket endpoint.
type Conn struct {
	Proto      string `json:"proto"`
	Family     int    `json:"family"`
	LocalAddr  string `json:"local_addr"`
	LocalPort  uint16 `json:"local_port"`
	RemoteAddr string `json:"remote_addr,omitempty"`
	RemotePort uint16 `json:"remote_port,omitempty"`
	State      string `json:"state,omitempty"`
	PID        uint32 `json:"pid"`
	Process    string `json:"process,omitempty"`
	CreatedAt  string `json:"created_at,omitempty"`
}

var tcpStates = map[uint32]string{1: "CLOSED", 2: "LISTEN", 3: "SYN_SENT", 4: "SYN_RCVD", 5: "ESTABLISHED",
	6: "FIN_WAIT1", 7: "FIN_WAIT2", 8: "CLOSE_WAIT", 9: "CLOSING", 10: "LAST_ACK", 11: "TIME_WAIT", 12: "DELETE_TCB"}

// TCPState names a MIB_TCP_STATE value.
func TCPState(s uint32) string {
	if n, ok := tcpStates[s]; ok {
		return n
	}
	return "UNKNOWN"
}

func isLocal(addr string) bool {
	ip := net.ParseIP(addr)
	return ip == nil || ip.IsLoopback() || ip.IsUnspecified()
}
