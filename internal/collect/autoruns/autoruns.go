// Package autoruns collects registry autostart locations (Run keys, Winlogon,
// IFEO, AppInit, Active Setup…) for the machine and every profile, plus the
// Startup folders.
package autoruns

import (
	"context"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/seal"
)

type collector struct{}

func init() { collect.Register(collector{}) }

func (collector) Name() string     { return "autoruns" }
func (collector) Volatility() int  { return collect.TierPersistence }
func (collector) NeedsAdmin() bool { return false }

func (collector) Collect(ctx context.Context, out seal.Sink) error { return collectAutoruns(ctx, out) }
