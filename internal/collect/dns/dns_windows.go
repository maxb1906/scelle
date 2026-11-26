//go:build windows

package dns

import (
	"context"
	"fmt"
	"sort"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/timeline"
	"github.com/maxb1906/scelle/internal/wmi"
)

func u32(v any) uint32 {
	switch x := v.(type) {
	case int32:
		return uint32(x)
	case uint32:
		return x
	case int64:
		return uint32(x)
	case uint16:
		return uint32(x)
	case int16:
		return uint32(x)
	case uint8:
		return uint32(x)
	case int:
		return uint32(x)
	}
	return 0
}

func str(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

func collectDNS(ctx context.Context, out seal.Sink) error {
	rows, err := wmi.Query(`root\StandardCimv2`, "SELECT Entry, Name, Type, Status, Section, TimeToLive, Data FROM MSFT_DNSClientCache",
		[]string{"Entry", "Name", "Type", "Status", "Section", "TimeToLive", "Data"})
	if err != nil {
		return err
	}
	var entries []Entry
	for _, r := range rows {
		entries = append(entries, Entry{Entry: str(r["Entry"]), Name: str(r["Name"]), Type: TypeName(u32(r["Type"])),
			Status: u32(r["Status"]), Section: sections[u32(r["Section"])], TTL: u32(r["TimeToLive"]), Data: str(r["Data"])})
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].Entry < entries[j].Entry })
	if err := out.WriteJSON("dns/cache.json", entries); err != nil {
		return err
	}
	o := collect.OptionsFrom(ctx)
	seen := map[string]bool{}
	var evs []timeline.Event
	for _, e := range entries {
		if seen[e.Entry] || e.Entry == "" {
			continue
		}
		seen[e.Entry] = true
		desc := "Résolution en cache : " + e.Entry
		if e.Data != "" {
			desc += " → " + e.Data
		}
		evs = append(evs, timeline.Event{Time: o.Start, Source: "dns", Type: "cache_dns", Description: desc,
			Reliability: timeline.ReliabilityCollection + " ; TTL restant " + fmt.Sprint(e.TTL) + " s", Artifact: "dns/cache.json"})
	}
	out.Timeline(evs...)
	return nil
}
