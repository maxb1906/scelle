//go:build windows

package eventlog

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/timeline"
)

var (
	wevtapi           = windows.NewLazySystemDLL("wevtapi.dll")
	procEvtQuery      = wevtapi.NewProc("EvtQuery")
	procEvtNext       = wevtapi.NewProc("EvtNext")
	procEvtRender     = wevtapi.NewProc("EvtRender")
	procEvtClose      = wevtapi.NewProc("EvtClose")
	procEvtExportLog  = wevtapi.NewProc("EvtExportLog")
	errChannelMissing = errors.New("channel not found")
)

const (
	evtQueryChannelPath      = 0x1
	evtQueryReverseDirection = 0x200
	evtQueryTolerateErrors   = 0x1000
	evtRenderEventXML        = 1
	errorNoMoreItems         = 259
	errorChannelNotFound     = 15007
	errorEvtInvalidQuery     = 15001
)

func evtClose(h uintptr) {
	if h != 0 {
		procEvtClose.Call(h)
	}
}

func lastErr(e error) error {
	if errno, ok := e.(syscall.Errno); ok && (errno == errorChannelNotFound || errno == 2) {
		return errChannelMissing
	}
	return e
}

func render(h uintptr, buf *[]uint16) (string, error) {
	var used, props uint32
	for i := 0; i < 3; i++ {
		r, _, e := procEvtRender.Call(0, h, evtRenderEventXML, uintptr(len(*buf)*2), uintptr(unsafe.Pointer(&(*buf)[0])),
			uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
		if r != 0 {
			return windows.UTF16ToString((*buf)[:used/2]), nil
		}
		if errno, ok := e.(syscall.Errno); ok && errno == 122 {
			*buf = make([]uint16, used/2+1)
			continue
		}
		return "", e
	}
	return "", errors.New("EvtRender: buffer")
}

func query(ctx context.Context, q Query, xpath string) ([]*Event, int, error) {
	ch := windows.StringToUTF16Ptr(q.Channel)
	xp := windows.StringToUTF16Ptr(xpath)
	rs, _, e := procEvtQuery.Call(0, uintptr(unsafe.Pointer(ch)), uintptr(unsafe.Pointer(xp)),
		evtQueryChannelPath|evtQueryReverseDirection|evtQueryTolerateErrors)
	if rs == 0 {
		return nil, 0, lastErr(e)
	}
	defer evtClose(rs)
	var out []*Event
	bad := 0
	handles := make([]uintptr, 64)
	buf := make([]uint16, 16384)
	for len(out) < q.Max {
		if ctx.Err() != nil {
			return out, bad, ctx.Err()
		}
		var n uint32
		r, _, e := procEvtNext.Call(rs, uintptr(len(handles)), uintptr(unsafe.Pointer(&handles[0])), 5000, 0, uintptr(unsafe.Pointer(&n)))
		if r == 0 {
			if errno, ok := e.(syscall.Errno); ok && errno == errorNoMoreItems {
				break
			}
			return out, bad, e
		}
		for _, h := range handles[:n] {
			s, err := render(h, &buf)
			evtClose(h)
			if err != nil {
				bad++
				continue
			}
			ev, err := ParseXML(s)
			if err != nil {
				bad++
				continue
			}
			out = append(out, ev)
		}
	}
	return out, bad, nil
}

func export(q Query, xpath, target string) error {
	r, _, e := procEvtExportLog.Call(0, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(q.Channel))),
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(xpath))), uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(target))),
		evtQueryChannelPath|evtQueryTolerateErrors)
	if r == 0 {
		return lastErr(e)
	}
	return nil
}

func collectEvents(ctx context.Context, out seal.Sink) error {
	o := collect.OptionsFrom(ctx)
	var all []timeline.Event
	var failures []*Event
	okAny := false
	for _, q := range Queries {
		if ctx.Err() != nil {
			break
		}
		xpath := q.XPath(o.Window)
		evs, bad, err := query(ctx, q, xpath)
		switch {
		case errors.Is(err, errChannelMissing):
			out.Log("query", seal.ResultSkipped, q.Channel+": channel not present")
			continue
		case err != nil && len(evs) == 0:
			out.Log("query", seal.ResultError, fmt.Sprintf("%s: %v", q.Channel, err))
			if q.Channel == "Security" && !o.Elevated {
				out.Shared().AppendString(collect.KeyPartial, "journal Security illisible sans droits administrateur")
			}
			continue
		case err != nil:
			out.Log("query", seal.ResultError, fmt.Sprintf("%s: %v (partial: %d events kept)", q.Channel, err, len(evs)))
		}
		okAny = true
		msg := fmt.Sprintf("%s: %d events (IDs %v, window %s)", q.Channel, len(evs), q.IDs, o.Window)
		if bad > 0 {
			msg += fmt.Sprintf(", %d unreadable", bad)
		}
		if len(evs) >= q.Max {
			msg += fmt.Sprintf(", capped at %d most recent", q.Max)
		}
		out.Log("query", seal.ResultOK, msg)
		artifact := "evenements/" + q.File + ".json"
		if err := out.WriteJSON(artifact, evs); err != nil {
			return err
		}
		for _, e := range evs {
			all = append(all, Timeline(e, artifact))
			if e.EventID == 4625 {
				failures = append(failures, e)
			}
		}
		// Raw filtered export for the analyst's own tools.
		if tmp, err := out.TempPath(strings.ReplaceAll(q.File, "/", "_") + "-*.evtx"); err == nil {
			if err := export(q, xpath, tmp); err != nil {
				out.Log("export", seal.ResultError, fmt.Sprintf("%s: EvtExportLog: %v", q.Channel, err))
			} else if err := out.Ingest("brut/evenements/"+q.File+".evtx", tmp); err != nil {
				out.Log("export", seal.ResultError, err.Error())
			}
		}
	}
	all = append(all, BruteForce(failures, 10)...)
	out.Timeline(all...)
	if !okAny {
		return errors.New("no event log could be read")
	}
	return nil
}
