//go:build !windows

package services

import (
	"context"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/seal"
)

func collectServices(ctx context.Context, out seal.Sink) error { return collect.ErrSkipped }
