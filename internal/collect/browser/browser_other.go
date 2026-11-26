//go:build !windows

package browser

import (
	"context"

	"github.com/maxb1906/scelle/internal/seal"
)

func collectBrowsers(ctx context.Context, out seal.Sink) error { return collectProfiles(ctx, out, nil) }
