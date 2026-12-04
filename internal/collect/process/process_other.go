//go:build !windows && !linux

package process

import (
	"context"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/seal"
)

func collectProcesses(ctx context.Context, out seal.Sink) error { return collect.ErrSkipped }
