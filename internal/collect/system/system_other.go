//go:build !windows && !linux

package system

import (
	"context"
	"os"
	"runtime"
	"time"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/seal"
)

// collectSystem on non-Windows hosts only records basic identity (development runs).
func collectSystem(ctx context.Context, out seal.Sink) error {
	h, _ := os.Hostname()
	now := time.Now()
	info := Info{Hostname: h, Arch: runtime.GOARCH, UTCTime: now.UTC().Format(time.RFC3339Nano),
		LocalTime: now.Format(time.RFC3339Nano), Extra: map[string]string{"os": runtime.GOOS}}
	out.Shared().Put(collect.KeyHost, seal.HostInfo{Hostname: h, OS: runtime.GOOS, Arch: runtime.GOARCH})
	return out.WriteJSON("systeme/systeme.json", info)
}
