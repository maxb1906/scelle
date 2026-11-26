//go:build !windows

package autoruns

import (
	"context"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/seal"
)

func collectAutoruns(ctx context.Context, out seal.Sink) error { return collect.ErrSkipped }
