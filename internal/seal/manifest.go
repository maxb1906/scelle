package seal

// FormatVersion identifies the archive layout.
const FormatVersion = "scelle/1"

// FileEntry describes one file stored in the archive.
type FileEntry struct {
	Path        string `json:"path"`
	SHA256      string `json:"sha256"`
	Size        int64  `json:"size"`
	CollectedAt string `json:"collected_at"`
	Collector   string `json:"collector"`
}

// ToolInfo identifies the collector binary.
type ToolInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Commit  string `json:"commit,omitempty"`
	SHA256  string `json:"sha256"`
	Path    string `json:"path"`
}

// CaseInfo is filled in by the operator.
type CaseInfo struct {
	Number   string `json:"number"`
	Operator string `json:"operator"`
	Reason   string `json:"reason"`
	// ReferenceTime is the time read by the operator on a trusted clock (optional).
	ReferenceTime string `json:"reference_time,omitempty"`
}

// HostInfo describes the analysed machine.
type HostInfo struct {
	Hostname      string  `json:"hostname"`
	Domain        string  `json:"domain,omitempty"`
	MachineSID    string  `json:"machine_sid,omitempty"`
	OS            string  `json:"os,omitempty"`
	Build         string  `json:"build,omitempty"`
	Arch          string  `json:"arch,omitempty"`
	TimeZone      string  `json:"timezone,omitempty"`
	LocalTime     string  `json:"local_time"`
	UTCTime       string  `json:"utc_time"`
	UptimeSeconds float64 `json:"uptime_seconds,omitempty"`
	BootTime      string  `json:"boot_time,omitempty"`
	// ClockOffsetSeconds is system clock minus operator reference time.
	ClockOffsetSeconds *float64 `json:"clock_offset_seconds,omitempty"`
	RunAs              string   `json:"run_as,omitempty"`
	Elevated           bool     `json:"elevated"`
	Privileges         []string `json:"privileges_enabled,omitempty"`
}

// CollectorStatus records how each collector ended.
type CollectorStatus struct {
	Name       string `json:"name"`
	Tier       int    `json:"tier"`
	Result     string `json:"result"`
	DurationMS int64  `json:"duration_ms"`
	Files      int    `json:"files"`
	Error      string `json:"error,omitempty"`
}

// CollectionInfo describes the run itself.
type CollectionInfo struct {
	Started  string `json:"started"`
	Finished string `json:"finished"`
	Profile  string `json:"profile"`
	Window   string `json:"timeline_window"`
	Partial  bool   `json:"partial"`
	// PartialReasons explains what could not be collected.
	PartialReasons []string `json:"partial_reasons,omitempty"`
	Encryption     string   `json:"encryption"`
	Recipients     []string `json:"recipients,omitempty"`
}

// Manifest is the authoritative inventory of the archive.
type Manifest struct {
	Format     string            `json:"format"`
	Tool       ToolInfo          `json:"tool"`
	Case       CaseInfo          `json:"case"`
	Host       HostInfo          `json:"host"`
	Collection CollectionInfo    `json:"collection"`
	Collectors []CollectorStatus `json:"collectors"`
	// Footprint documents what Scellé itself left on the machine.
	Footprint []string    `json:"scelle_footprint"`
	Files     []FileEntry `json:"files"`
	Journal   struct {
		Entries  int    `json:"entries"`
		LastHash string `json:"last_hash"`
	} `json:"journal"`
	SigningPublicKey string `json:"signing_public_key,omitempty"`
}

// Signature is stored in manifest.json.sig.
type Signature struct {
	Algorithm string `json:"algorithm"`
	PublicKey string `json:"public_key"`
	Signature string `json:"signature"`
	// Ephemeral is true when the key was generated for this collection only:
	// the public key must then be authenticated out of band (sealing sheet).
	Ephemeral bool `json:"ephemeral"`
}
