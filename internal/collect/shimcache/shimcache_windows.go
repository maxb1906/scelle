//go:build windows

package shimcache

import (
	"bytes"
	"context"

	"golang.org/x/sys/windows/registry"

	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/win"
)

func collectShimcache(ctx context.Context, out seal.Sink) error {
	k, err := win.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache`)
	if err != nil {
		return err
	}
	defer k.Close()
	b, _, err := k.GetBinaryValue("AppCompatCache")
	if err != nil {
		return err
	}
	out.CopyFrom("brut/shimcache/AppCompatCache.bin", bytes.NewReader(b))
	es, err := Parse(b)
	if err != nil {
		out.Log("shimcache_parse", seal.ResultError, err.Error())
	}
	out.Log("shimcache", seal.ResultInfo, "registry copy is written at shutdown: entries of the current boot are not included")
	out.Timeline(Events(es)...)
	return out.WriteJSON("execution/shimcache.json", es)
}
