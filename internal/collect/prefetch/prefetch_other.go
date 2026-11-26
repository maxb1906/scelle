//go:build !windows

package prefetch

import (
	"context"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/seal"
)

func collectPrefetch(ctx context.Context, out seal.Sink) error { return collect.ErrSkipped }
