//go:build windows

package services

import (
	"context"
	"os"
	"strings"
	"sync"

	"golang.org/x/sys/windows/registry"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/collect/persist"
	"github.com/maxb1906/scelle/internal/regview"
	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/timeline"
)

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func collectServices(ctx context.Context, out seal.Sink) error {
	o := collect.OptionsFrom(ctx)
	vars := persist.BaseVars(os.Environ())
	root, err := regview.Live(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services`)
	if err != nil {
		return err
	}
	defer root.Close()
	since := o.Since()
	var entries []persist.Entry
	for _, name := range root.SubkeyNames() {
		k, err := root.Subkey(name)
		if err != nil {
			continue
		}
		img := regview.Str(k, "ImagePath")
		typ := regview.Num(k, "Type")
		if img == "" && typ == 0 {
			k.Close()
			continue
		}
		e := persist.Entry{Mechanism: "service", Location: `HKLM\SYSTEM\CurrentControlSet\Services\` + name, Name: name,
			Command: img, LastWrite: k.LastWrite(), User: regview.Str(k, "ObjectName"),
			Extra: map[string]any{"display_name": regview.Str(k, "DisplayName"), "start": StartName(regview.Num(k, "Start")),
				"type": TypeName(typ), "type_raw": typ}}
		if img != "" {
			e.Image, e.Payload = persist.Resolve(img, vars, exists)
		}
		if pk, err := k.Subkey("Parameters"); err == nil {
			if dll := regview.Str(pk, "ServiceDll"); dll != "" {
				e.Payload = persist.NormalisePath(dll, vars)
				e.Extra["service_dll"] = e.Payload
			}
			pk.Close()
		}
		if cmd := regview.Str(k, "FailureCommand"); cmd != "" {
			e.Extra["failure_command"] = cmd
			e.Flag(timeline.ToCheck, "Commande exécutée en cas d'échec du service")
		}
		entries = append(entries, e)
		k.Close()
	}
	// Fast profile: verify third-party and recently modified services only.
	var wg sync.WaitGroup
	ch := make(chan int)
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range ch {
				e := &entries[i]
				low := strings.ToLower(e.Image)
				recent := !since.IsZero() && e.LastWrite.After(since)
				verify := o.Profile == collect.Full || recent || !strings.Contains(low, `\windows\`)
				persist.Evaluate(e, verify)
				if recent && e.Signature != nil && (e.Signature.Status != "valide" || !strings.Contains(e.Signature.Signer, "Microsoft")) {
					e.Flag(timeline.ToCheck, "Service créé ou modifié dans la fenêtre de collecte")
				}
			}
		}()
	}
	for i := range entries {
		if ctx.Err() != nil {
			break
		}
		ch <- i
	}
	close(ch)
	wg.Wait()
	var evs []timeline.Event
	for i := range entries {
		ev := entries[i].Event("services", "persistance/services.json")
		ev.Description = "Service " + entries[i].Name + " (" + entries[i].Extra["start"].(string) + ", " + entries[i].Extra["type"].(string) + ") : " + entries[i].Command
		evs = append(evs, ev)
	}
	out.Timeline(evs...)
	return out.WriteJSON("persistance/services.json", entries)
}
