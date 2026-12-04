//go:build !windows && !linux

package network

import (
	"context"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/seal"
)

func collectNetwork(ctx context.Context, out seal.Sink) error {
	return collect.ErrSkipped
}
