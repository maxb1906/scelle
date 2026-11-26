// Package all registers every collector. Import it for side effects.
package all

import (
	_ "github.com/maxb1906/scelle/internal/collect/dns"
	_ "github.com/maxb1906/scelle/internal/collect/network"
	_ "github.com/maxb1906/scelle/internal/collect/process"
	_ "github.com/maxb1906/scelle/internal/collect/system"
)
