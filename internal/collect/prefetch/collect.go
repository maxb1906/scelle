package prefetch

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/maxb1906/scelle/internal/heuristics"
	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/timeline"
)

// collectDir parses every .pf of dir.
func collectDir(ctx context.Context, out seal.Sink, dir string, dec Decompressor) error {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var infos []*Info
	var evs []timeline.Event
	var errs []string
	for _, de := range ents {
		if ctx.Err() != nil {
			break
		}
		if de.IsDir() || !strings.EqualFold(filepath.Ext(de.Name()), ".pf") {
			continue
		}
		p := filepath.Join(dir, de.Name())
		f, err := seal.OpenReadOnly(p)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", de.Name(), err))
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(f, 32<<20))
		f.Close()
		rawPath := "brut/prefetch/" + de.Name()
		out.CopyFrom(rawPath, bytes.NewReader(raw))
		in, err := Parse(de.Name(), raw, dec)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", de.Name(), err))
			continue
		}
		infos = append(infos, in)
		res := heuristics.Path(in.ExePath, heuristics.SigUnknown)
		res.Merge(heuristics.Path(`C:\`+in.Executable, heuristics.SigUnknown))
		mark := timeline.Max(res.Marking, timeline.Info)
		for i, t := range in.LastRuns {
			desc := fmt.Sprintf("Exécution de %s (exécution n° -%d sur %d au total)", in.Executable, i, in.RunCount)
			if i == 0 {
				desc = fmt.Sprintf("Dernière exécution de %s (%d exécutions au total)", in.Executable, in.RunCount)
			}
			evs = append(evs, timeline.Event{Time: t, Source: "prefetch", Type: "execution", Description: desc,
				Path: in.ExePath, Marking: mark, Reasons: res.Reasons, Reliability: timeline.ReliabilityExecution, Artifact: rawPath})
		}
	}
	if len(errs) > 0 {
		out.Log("prefetch_parse", seal.ResultError, strings.Join(errs, "; "))
	}
	sort.Slice(infos, func(i, j int) bool { return infos[i].File < infos[j].File })
	out.Timeline(evs...)
	return out.WriteJSON("execution/prefetch.json", infos)
}
