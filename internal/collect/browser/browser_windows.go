//go:build windows

package browser

import (
	"context"

	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/win"
)

func collectBrowsers(ctx context.Context, out seal.Sink) error {
	users := map[string]string{}
	for sid, p := range win.UserProfiles() {
		name := win.SIDName(sid)
		if name == "" {
			name = sid
		}
		users[name] = p
	}
	return collectProfiles(ctx, out, users)
}
