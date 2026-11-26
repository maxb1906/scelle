//go:build !windows

package wmipersist

import (
	"context"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/seal"
)

func collectWMI(ctx context.Context, out seal.Sink) error { return collect.ErrSkipped }
