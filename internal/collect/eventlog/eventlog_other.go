//go:build !windows

package eventlog

import (
	"context"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/seal"
)

func collectEvents(ctx context.Context, out seal.Sink) error { return collect.ErrSkipped }
