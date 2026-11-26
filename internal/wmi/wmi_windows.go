//go:build windows

// Package wmi runs read-only WQL queries on local namespaces through COM
// (go-ole). It never calls methods that modify the repository.
package wmi

import (
	"errors"
	"fmt"
	"runtime"
	"strings"

	ole "github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
)

// Row is one WMI instance (requested properties only).
type Row map[string]any

// Query executes a WQL SELECT on a local namespace and returns the requested properties.
func Query(namespace, wql string, props []string) (rows []Row, err error) {
	if !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(wql)), "SELECT ") {
		return nil, errors.New("wmi: only SELECT queries are allowed")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("wmi panic: %v", r)
			}
		}()
		rows, err = query(namespace, wql, props)
	}()
	<-done
	return rows, err
}

func query(namespace, wql string, props []string) ([]Row, error) {
	if err := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED); err != nil {
		var oe *ole.OleError
		// S_FALSE (already initialised) is fine.
		if !errors.As(err, &oe) || (oe.Code() != 0x00000001 && oe.Code() != 0x80010106) {
			return nil, err
		}
	}
	defer ole.CoUninitialize()
	unk, err := oleutil.CreateObject("WbemScripting.SWbemLocator")
	if err != nil {
		return nil, err
	}
	defer unk.Release()
	loc, err := unk.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return nil, err
	}
	defer loc.Release()
	// "." = local machine only.
	svcRaw, err := oleutil.CallMethod(loc, "ConnectServer", ".", namespace)
	if err != nil {
		return nil, fmt.Errorf("connect %s: %w", namespace, err)
	}
	svc := svcRaw.ToIDispatch()
	defer svcRaw.Clear()
	// wbemFlagReturnImmediately|wbemFlagForwardOnly = 0x30
	resRaw, err := oleutil.CallMethod(svc, "ExecQuery", wql, "WQL", 0x30)
	if err != nil {
		return nil, fmt.Errorf("query %s: %w", wql, err)
	}
	res := resRaw.ToIDispatch()
	defer resRaw.Clear()
	var rows []Row
	err = oleutil.ForEach(res, func(v *ole.VARIANT) error {
		item := v.ToIDispatch()
		row := Row{}
		for _, p := range props {
			pv, err := oleutil.GetProperty(item, p)
			if err != nil {
				continue
			}
			row[p] = convert(pv)
			pv.Clear()
		}
		rows = append(rows, row)
		return nil
	})
	return rows, err
}

func convert(v *ole.VARIANT) any {
	if v.VT&ole.VT_ARRAY != 0 {
		if arr := v.ToArray(); arr != nil {
			return arr.ToValueArray()
		}
		return nil
	}
	switch v.VT {
	case ole.VT_NULL, ole.VT_EMPTY:
		return nil
	}
	return v.Value()
}
