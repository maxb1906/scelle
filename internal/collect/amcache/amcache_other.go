//go:build !windows

package amcache

import (
	"context"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/seal"
)

func collectAmcache(ctx context.Context, out seal.Sink) error { return collect.ErrSkipped }
