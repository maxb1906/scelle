//go:build !windows

package tasks

import (
	"context"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/seal"
)

func collectTasks(ctx context.Context, out seal.Sink) error { return collect.ErrSkipped }
