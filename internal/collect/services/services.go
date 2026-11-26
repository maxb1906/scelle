// Package services collects the service configuration from
// HKLM\SYSTEM\CurrentControlSet\Services (ImagePath, start type, account,
// ServiceDll, key LastWrite) and verifies the binaries.
package services

import (
	"context"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/seal"
)

type collector struct{}

func init() { collect.Register(collector{}) }

func (collector) Name() string     { return "services" }
func (collector) Volatility() int  { return collect.TierPersistence }
func (collector) NeedsAdmin() bool { return false }

func (collector) Collect(ctx context.Context, out seal.Sink) error { return collectServices(ctx, out) }

// StartName names a service start type.
func StartName(s uint64) string {
	return map[uint64]string{0: "boot", 1: "system", 2: "auto", 3: "manuel", 4: "désactivé"}[s]
}

// TypeName names a service type.
func TypeName(t uint64) string {
	switch {
	case t&0x1 != 0:
		return "pilote noyau"
	case t&0x2 != 0:
		return "pilote système de fichiers"
	case t&0x10 != 0:
		return "processus propre"
	case t&0x20 != 0:
		return "processus partagé"
	}
	return "autre"
}
