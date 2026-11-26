// Package all registers every collector. Import it for side effects.
package all

import (
	_ "github.com/maxb1906/scelle/internal/collect/amcache"
	_ "github.com/maxb1906/scelle/internal/collect/autoruns"
	_ "github.com/maxb1906/scelle/internal/collect/browser"
	_ "github.com/maxb1906/scelle/internal/collect/dns"
	_ "github.com/maxb1906/scelle/internal/collect/eventlog"
	_ "github.com/maxb1906/scelle/internal/collect/network"
	_ "github.com/maxb1906/scelle/internal/collect/prefetch"
	_ "github.com/maxb1906/scelle/internal/collect/process"
	_ "github.com/maxb1906/scelle/internal/collect/services"
	_ "github.com/maxb1906/scelle/internal/collect/shimcache"
	_ "github.com/maxb1906/scelle/internal/collect/system"
	_ "github.com/maxb1906/scelle/internal/collect/tasks"
	_ "github.com/maxb1906/scelle/internal/collect/wmipersist"
)
