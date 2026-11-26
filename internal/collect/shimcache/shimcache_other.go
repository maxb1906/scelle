//go:build !windows

package shimcache

import (
	"context"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/seal"
)

func collectShimcache(ctx context.Context, out seal.Sink) error { return collect.ErrSkipped }
