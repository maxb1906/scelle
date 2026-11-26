//go:build !windows

package dns

import (
	"context"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/seal"
)

func collectDNS(ctx context.Context, out seal.Sink) error { return collect.ErrSkipped }
