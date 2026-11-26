// Package tasks collects scheduled tasks from the XML definitions in
// System32\Tasks and from the registry TaskCache, and correlates both to
// detect hidden tasks (security descriptor removed, XML deleted).
package tasks

import (
	"context"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/seal"
)

type collector struct{}

func init() { collect.Register(collector{}) }

func (collector) Name() string     { return "taches" }
func (collector) Volatility() int  { return collect.TierPersistence }
func (collector) NeedsAdmin() bool { return false }

func (collector) Collect(ctx context.Context, out seal.Sink) error { return collectTasks(ctx, out) }
