//go:build windows

package wmipersist

import (
	"context"
	"fmt"
	"strings"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/collect/persist"
	"github.com/maxb1906/scelle/internal/heuristics"
	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/timeline"
	"github.com/maxb1906/scelle/internal/wmi"
)

const ns = `root\subscription`

var queries = []struct {
	class string
	props []string
}{
	{"__EventFilter", []string{"Name", "Query", "QueryLanguage", "EventNamespace", "CreatorSID", "__PATH"}},
	{"CommandLineEventConsumer", []string{"Name", "CommandLineTemplate", "ExecutablePath", "WorkingDirectory", "CreatorSID", "__PATH"}},
	{"ActiveScriptEventConsumer", []string{"Name", "ScriptingEngine", "ScriptText", "ScriptFileName", "CreatorSID", "__PATH"}},
	{"NTEventLogEventConsumer", []string{"Name", "SourceName", "CreatorSID", "__PATH"}},
	{"LogFileEventConsumer", []string{"Name", "Filename", "Text", "CreatorSID", "__PATH"}},
	{"SMTPEventConsumer", []string{"Name", "SMTPServer", "ToLine", "CreatorSID", "__PATH"}},
	{"__FilterToConsumerBinding", []string{"Filter", "Consumer", "CreatorSID", "__PATH"}},
}

func s(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case []any:
		var p []string
		for _, e := range x {
			p = append(p, fmt.Sprint(e))
		}
		return strings.Join(p, "-")
	}
	return fmt.Sprint(v)
}

func collectWMI(ctx context.Context, out seal.Sink) error {
	o := collect.OptionsFrom(ctx)
	res := map[string][]wmi.Row{}
	var errs []string
	for _, q := range queries {
		rows, err := wmi.Query(ns, "SELECT * FROM "+q.class, q.props)
		if err != nil {
			errs = append(errs, q.class+": "+err.Error())
			continue
		}
		res[q.class] = rows
	}
	if len(res) == 0 && len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	if len(errs) > 0 {
		out.Log("wmi_query", seal.ResultError, strings.Join(errs, "; "))
	}
	var entries []persist.Entry
	add := func(class string, r wmi.Row, cmd string) {
		name := s(r["Name"])
		e := persist.Entry{Mechanism: "wmi_" + strings.ToLower(class), Location: ns + `:` + class, Name: name,
			Command: cmd, User: s(r["CreatorSID"]), LastWrite: o.Start, TimeKind: timeline.ReliabilityCollection,
			Extra: map[string]any{}}
		for k, v := range r {
			e.Extra[k] = s(v)
		}
		if !benign[name] {
			switch class {
			case "CommandLineEventConsumer", "ActiveScriptEventConsumer":
				e.Flag(timeline.Suspicious, "Consommateur WMI permanent exécutant du code ("+class+")")
			case "__FilterToConsumerBinding":
				e.Flag(timeline.ToCheck, "Liaison filtre → consommateur WMI")
			default:
				e.Flag(timeline.ToCheck, "Abonnement WMI permanent non standard")
			}
		}
		e.Marking = timeline.Max(e.Marking, heuristics.CommandLine(cmd).Marking)
		e.Reasons = append(e.Reasons, heuristics.CommandLine(cmd).Reasons...)
		entries = append(entries, e)
	}
	for _, r := range res["__EventFilter"] {
		add("__EventFilter", r, s(r["Query"]))
	}
	for _, r := range res["CommandLineEventConsumer"] {
		cmd := s(r["CommandLineTemplate"])
		if cmd == "" {
			cmd = s(r["ExecutablePath"])
		}
		add("CommandLineEventConsumer", r, cmd)
	}
	for _, r := range res["ActiveScriptEventConsumer"] {
		txt := s(r["ScriptText"])
		if txt == "" {
			txt = s(r["ScriptFileName"])
		}
		add("ActiveScriptEventConsumer", r, txt)
	}
	for _, c := range []string{"NTEventLogEventConsumer", "LogFileEventConsumer", "SMTPEventConsumer"} {
		for _, r := range res[c] {
			add(c, r, "")
		}
	}
	for _, r := range res["__FilterToConsumerBinding"] {
		f, c := s(r["Filter"]), s(r["Consumer"])
		r["Name"] = f + " → " + c
		e := len(entries)
		add("__FilterToConsumerBinding", r, "")
		if strings.Contains(f, "SCM Event Log Filter") || strings.Contains(f, "BVTFilter") {
			entries[e].Marking, entries[e].Reasons = timeline.Info, nil
		}
	}
	var evs []timeline.Event
	for i := range entries {
		if entries[i].Marking != timeline.Info {
			evs = append(evs, entries[i].Event("wmi", "persistance/wmi.json"))
		}
	}
	out.Timeline(evs...)
	out.WriteJSON("persistance/wmi_brut.json", res)
	return out.WriteJSON("persistance/wmi.json", entries)
}
