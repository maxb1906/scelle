// Package system collects the identity and clock of the machine, the audit
// policy, sessions, shares and drives.
package system

import (
	"context"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/seal"
)

type collector struct{}

func init() { collect.Register(collector{}) }

func (collector) Name() string     { return "systeme" }
func (collector) Volatility() int  { return collect.TierSystem }
func (collector) NeedsAdmin() bool { return false }

func (collector) Collect(ctx context.Context, out seal.Sink) error { return collectSystem(ctx, out) }

// Info is written to systeme/systeme.json.
type Info struct {
	Hostname       string            `json:"hostname"`
	NetBIOSName    string            `json:"netbios_name,omitempty"`
	Domain         string            `json:"domain,omitempty"`
	MachineSID     string            `json:"machine_sid,omitempty"`
	ProductName    string            `json:"product_name,omitempty"`
	DisplayVersion string            `json:"display_version,omitempty"`
	EditionID      string            `json:"edition_id,omitempty"`
	Version        string            `json:"version,omitempty"`
	Build          string            `json:"build,omitempty"`
	InstallDate    string            `json:"install_date,omitempty"`
	Arch           string            `json:"arch"`
	TimeZone       string            `json:"timezone,omitempty"`
	TimeZoneBias   int               `json:"timezone_bias_minutes"`
	UTCTime        string            `json:"utc_time"`
	LocalTime      string            `json:"local_time"`
	UptimeSeconds  float64           `json:"uptime_seconds"`
	BootTime       string            `json:"boot_time,omitempty"`
	RunAs          string            `json:"run_as,omitempty"`
	RunAsSID       string            `json:"run_as_sid,omitempty"`
	Elevated       bool              `json:"elevated"`
	Integrity      string            `json:"integrity,omitempty"`
	SystemRoot     string            `json:"system_root,omitempty"`
	Extra          map[string]string `json:"extra,omitempty"`
}

// AuditSetting is one advanced audit subcategory.
type AuditSetting struct {
	Subcategory string `json:"subcategory"`
	GUID        string `json:"guid"`
	Success     bool   `json:"success"`
	Failure     bool   `json:"failure"`
	Events      string `json:"events"`
}

// Audit is written to systeme/audit.json.
type Audit struct {
	Subcategories            []AuditSetting `json:"subcategories"`
	ProcessCreationAudited   bool           `json:"process_creation_audited"`
	CommandLineInEvents      bool           `json:"process_creation_include_cmdline"`
	ScriptBlockLogging       bool           `json:"powershell_script_block_logging"`
	SysmonInstalled          bool           `json:"sysmon_installed"`
	SysmonService            string         `json:"sysmon_service,omitempty"`
	Error                    string         `json:"error,omitempty"`
	ForceSubcategoryOverride bool           `json:"scenoapplylegacyauditpolicy"`
}
