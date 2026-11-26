package collect

import "github.com/maxb1906/scelle/internal/seal"

// Keys of the cross-collector store (seal.Shared).
const (
	// KeyHost holds a seal.HostInfo filled by the system collector.
	KeyHost = "host"
	// KeyConnections holds map[uint32][]string: PID → remote endpoints (network collector).
	KeyConnections = "connections"
	// KeyAuditProcessCreation holds a bool: is 4688 auditing enabled.
	KeyAuditProcessCreation = "audit_4688"
	// KeyPartial holds []string: reasons the collection is partial (appended by collectors).
	KeyPartial = "partial"
)

// HostFrom returns the host info published by the system collector.
func HostFrom(s *seal.Shared) (seal.HostInfo, bool) {
	v, ok := s.Get(KeyHost)
	if !ok {
		return seal.HostInfo{}, false
	}
	h, ok := v.(seal.HostInfo)
	return h, ok
}
