package eventlog

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/seal"
)

type collector struct{}

func init() { collect.Register(collector{}) }

func (collector) Name() string     { return "evenements" }
func (collector) Volatility() int  { return collect.TierLogs }
func (collector) NeedsAdmin() bool { return false }

func (collector) Collect(ctx context.Context, out seal.Sink) error { return collectEvents(ctx, out) }

// Query is one channel and its event IDs.
type Query struct {
	Channel string
	File    string
	IDs     []uint32
	Extra   string // additional XPath condition
	Max     int
}

// Queries is the event selection (extended list, decision of 2026-11-26).
var Queries = []Query{
	{Channel: "Security", File: "security", IDs: []uint32{4624, 4625, 4688, 4698, 4720, 4732, 1102, 4697}, Max: 50000},
	// 4672 is very verbose: SYSTEM logons are excluded.
	{Channel: "Security", File: "security_4672", IDs: []uint32{4672}, Extra: "*[EventData[Data[@Name='SubjectUserSid']!='S-1-5-18']]", Max: 5000},
	{Channel: "System", File: "system", IDs: []uint32{7045, 104}, Max: 10000},
	{Channel: "Microsoft-Windows-PowerShell/Operational", File: "powershell", IDs: []uint32{4104}, Max: 10000},
	{Channel: "Microsoft-Windows-Sysmon/Operational", File: "sysmon", IDs: []uint32{1, 3, 11, 13}, Max: 50000},
}

// XPath builds the query for a window (0 = no time filter).
func (q Query) XPath(window time.Duration) string {
	var ids []string
	for _, id := range q.IDs {
		ids = append(ids, fmt.Sprintf("EventID=%d", id))
	}
	cond := "(" + strings.Join(ids, " or ") + ")"
	if window > 0 {
		cond += fmt.Sprintf(" and TimeCreated[timediff(@SystemTime) <= %d]", window.Milliseconds())
	}
	x := "*[System[" + cond + "]]"
	if q.Extra != "" {
		x += " and " + q.Extra
	}
	return x
}
