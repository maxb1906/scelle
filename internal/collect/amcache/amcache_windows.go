//go:build windows

package amcache

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"

	"golang.org/x/sys/windows"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/ntfs"
	"github.com/maxb1906/scelle/internal/regf"
	"github.com/maxb1906/scelle/internal/seal"
)

func collectAmcache(ctx context.Context, out seal.Sink) error {
	o := collect.OptionsFrom(ctx)
	sysroot, _ := windows.GetSystemWindowsDirectory()
	path := filepath.Join(sysroot, `appcompat\Programs\Amcache.hve`)
	data, method, err := ntfs.ReadLocked(path, 1<<30)
	if err != nil {
		return err
	}
	out.Log("read_amcache", seal.ResultOK, fmt.Sprintf("%s read via %s (%d bytes)", path, method, len(data)))
	if o.Profile == collect.Full {
		out.CopyFrom("brut/amcache/Amcache.hve", bytes.NewReader(data))
		for _, l := range []string{".LOG1", ".LOG2"} {
			if b, _, err := ntfs.ReadLocked(path+l, 256<<20); err == nil {
				out.CopyFrom("brut/amcache/Amcache.hve"+l, bytes.NewReader(b))
			}
		}
	}
	h, err := regf.Open(data)
	if err != nil {
		return err
	}
	if h.Dirty {
		out.Log("read_amcache", seal.ResultInfo, "hive dirty: transaction logs not replayed, recent entries may be missing")
	}
	r, err := Parse(h)
	if err != nil {
		return err
	}
	out.Timeline(Events(r)...)
	return out.WriteJSON("execution/amcache.json", r)
}
