// Package wmipersist collects permanent WMI event subscriptions
// (root\subscription): filters, consumers and bindings. Read-only WQL.
package wmipersist

import (
	"context"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/seal"
)

type collector struct{}

func init() { collect.Register(collector{}) }

func (collector) Name() string     { return "wmi" }
func (collector) Volatility() int  { return collect.TierPersistence }
func (collector) NeedsAdmin() bool { return true }

func (collector) Collect(ctx context.Context, out seal.Sink) error { return collectWMI(ctx, out) }

// Known benign subscriptions shipped with Windows.
var benign = map[string]bool{"SCM Event Log Consumer": true, "SCM Event Log Filter": true, "BVTFilter": true, "BVTConsumer": true}
