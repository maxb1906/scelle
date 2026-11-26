//go:build windows

package prefetch

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/win"
)

var (
	ntdll                    = windows.NewLazySystemDLL("ntdll.dll")
	procRtlDecompressBuffer  = ntdll.NewProc("RtlDecompressBufferEx")
	procRtlGetWorkSpaceSize  = ntdll.NewProc("RtlGetCompressionWorkSpaceSize")
	compressionFormatXpressH = uintptr(4)
)

// rtlDecompress uses the Windows implementation (authoritative).
func rtlDecompress(in []byte, size int) ([]byte, error) {
	if len(in) == 0 {
		return nil, fmt.Errorf("empty input")
	}
	var ws, fs uint32
	if r, _, _ := procRtlGetWorkSpaceSize.Call(compressionFormatXpressH, uintptr(unsafe.Pointer(&ws)), uintptr(unsafe.Pointer(&fs))); r != 0 {
		return nil, fmt.Errorf("RtlGetCompressionWorkSpaceSize: 0x%x", r)
	}
	work := make([]byte, ws+1)
	out := make([]byte, size)
	var final uint32
	r, _, _ := procRtlDecompressBuffer.Call(compressionFormatXpressH, uintptr(unsafe.Pointer(&out[0])), uintptr(size),
		uintptr(unsafe.Pointer(&in[0])), uintptr(len(in)), uintptr(unsafe.Pointer(&final)), uintptr(unsafe.Pointer(&work[0])))
	if r != 0 {
		return nil, fmt.Errorf("RtlDecompressBufferEx: 0x%x", r)
	}
	return out[:final], nil
}

func collectPrefetch(ctx context.Context, out seal.Sink) error {
	if k, err := win.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters`); err == nil {
		out.Log("prefetch_config", seal.ResultInfo, fmt.Sprintf("EnablePrefetcher=%d", win.Uint(k, "EnablePrefetcher")))
		k.Close()
	}
	sysroot, _ := windows.GetSystemWindowsDirectory()
	dir := filepath.Join(sysroot, "Prefetch")
	if _, err := os.Stat(dir); err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	return collectDir(ctx, out, dir, rtlDecompress)
}
