// Package dns collects the DNS client cache (WMI MSFT_DNSClientCache).
package dns

import (
	"context"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/seal"
)

type collector struct{}

func init() { collect.Register(collector{}) }

func (collector) Name() string     { return "dns" }
func (collector) Volatility() int  { return collect.TierDNS }
func (collector) NeedsAdmin() bool { return false }

func (collector) Collect(ctx context.Context, out seal.Sink) error { return collectDNS(ctx, out) }

// Entry is one cached record.
type Entry struct {
	Entry   string `json:"entry"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Status  uint32 `json:"status"`
	Section string `json:"section"`
	TTL     uint32 `json:"ttl"`
	Data    string `json:"data"`
}

var recordTypes = map[uint32]string{1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS"}

// TypeName names a DNS record type.
func TypeName(t uint32) string {
	if n, ok := recordTypes[t]; ok {
		return n
	}
	return "TYPE" + itoa(t)
}

func itoa(n uint32) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

var sections = map[uint32]string{1: "Answer", 2: "Authority", 3: "Additional"}
