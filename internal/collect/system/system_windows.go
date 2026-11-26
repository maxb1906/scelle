//go:build windows

package system

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/win"
	"github.com/maxb1906/scelle/internal/winutil"
)

var (
	kernel32              = windows.NewLazySystemDLL("kernel32.dll")
	procGetTickCount64    = kernel32.NewProc("GetTickCount64")
	advapi32              = windows.NewLazySystemDLL("advapi32.dll")
	procAuditQuerySystem  = advapi32.NewProc("AuditQuerySystemPolicy")
	procAuditFree         = advapi32.NewProc("AuditFree")
	wtsapi32              = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSQuerySession   = wtsapi32.NewProc("WTSQuerySessionInformationW")
	procWTSFreeMemory     = wtsapi32.NewProc("WTSFreeMemory")
	netapi32              = windows.NewLazySystemDLL("netapi32.dll")
	procNetShareEnum      = netapi32.NewProc("NetShareEnum")
	procNetApiBufferFree  = netapi32.NewProc("NetApiBufferFree")
	mpr                   = windows.NewLazySystemDLL("mpr.dll")
	procWNetGetConnection = mpr.NewProc("WNetGetConnectionW")
)

func computerName(t uint32) string {
	n := uint32(256)
	b := make([]uint16, n)
	if err := windows.GetComputerNameEx(t, &b[0], &n); err != nil {
		return ""
	}
	return windows.UTF16ToString(b[:n])
}

func nativeArch() string {
	var pm, nm uint16
	if err := windows.IsWow64Process2(windows.CurrentProcess(), &pm, &nm); err == nil {
		switch nm {
		case 0x8664:
			return "amd64"
		case 0xAA64:
			return "arm64"
		case 0x14c:
			return "x86"
		}
	}
	return runtime.GOARCH
}

func collectSystem(ctx context.Context, out seal.Sink) error {
	now := time.Now()
	info := Info{
		Hostname:    computerName(windows.ComputerNameDnsHostname),
		NetBIOSName: computerName(windows.ComputerNameNetBIOS),
		Domain:      computerName(windows.ComputerNameDnsDomain),
		Arch:        nativeArch(),
		UTCTime:     now.UTC().Format(time.RFC3339Nano),
		LocalTime:   now.Format(time.RFC3339Nano),
		Elevated:    winutil.IsElevated(),
		SystemRoot:  windowsDir(),
		Extra:       map[string]string{"binary_arch": runtime.GOARCH},
	}
	if info.Hostname == "" {
		info.Hostname = info.NetBIOSName
	}
	if sid, _, typ, err := windows.LookupSID("", info.NetBIOSName); err == nil && (typ == windows.SidTypeDomain || typ == windows.SidTypeComputer) {
		info.MachineSID = sid.String()
	}
	if k, err := win.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`); err == nil {
		info.ProductName = win.String(k, "ProductName")
		info.DisplayVersion = win.String(k, "DisplayVersion")
		info.EditionID = win.String(k, "EditionID")
		build := win.String(k, "CurrentBuild")
		if ubr := win.Uint(k, "UBR"); ubr > 0 {
			build = fmt.Sprintf("%s.%d", build, ubr)
		}
		info.Build = build
		if d := win.Uint(k, "InstallDate"); d > 0 {
			info.InstallDate = time.Unix(int64(d), 0).UTC().Format(time.RFC3339)
		}
		k.Close()
	}
	v := windows.RtlGetVersion()
	info.Version = fmt.Sprintf("%d.%d.%d", v.MajorVersion, v.MinorVersion, v.BuildNumber)
	if v.BuildNumber >= 22000 && strings.HasPrefix(info.ProductName, "Windows 10") {
		info.ProductName = "Windows 11" + strings.TrimPrefix(info.ProductName, "Windows 10")
	}
	if k, err := win.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\TimeZoneInformation`); err == nil {
		info.TimeZone = win.String(k, "TimeZoneKeyName")
		info.TimeZoneBias = int(int32(uint32(win.Uint(k, "Bias"))))
		if win.Uint(k, "RealTimeIsUniversal") == 1 {
			info.Extra["real_time_is_universal"] = "1"
		}
		k.Close()
	}
	if r, _, _ := procGetTickCount64.Call(); r != 0 {
		up := time.Duration(r) * time.Millisecond
		info.UptimeSeconds = up.Seconds()
		info.BootTime = now.Add(-up).UTC().Format(time.RFC3339Nano)
	}
	tok := windows.GetCurrentProcessToken()
	info.RunAsSID, info.RunAs = win.TokenUser(tok)
	info.Integrity = win.TokenIntegrity(tok)
	if err := out.WriteJSON("systeme/systeme.json", info); err != nil {
		return err
	}
	out.Shared().Put(collect.KeyHost, seal.HostInfo{
		Hostname: info.Hostname, Domain: info.Domain, MachineSID: info.MachineSID,
		OS: strings.TrimSpace(info.ProductName + " " + info.DisplayVersion), Build: info.Build, Arch: info.Arch,
		TimeZone:      fmt.Sprintf("%s (UTC%+.1f h)", info.TimeZone, -float64(info.TimeZoneBias)/60),
		UptimeSeconds: info.UptimeSeconds, BootTime: info.BootTime, RunAs: info.RunAs,
	})

	audit := collectAudit()
	out.Shared().Put(collect.KeyAuditProcessCreation, audit.ProcessCreationAudited)
	if err := out.WriteJSON("systeme/audit.json", audit); err != nil {
		out.Log("audit", seal.ResultError, err.Error())
	}
	if !audit.ProcessCreationAudited {
		out.Log("audit", seal.ResultInfo, "process creation auditing (4688) is disabled")
	}

	out.WriteJSON("systeme/sessions.json", sessions())
	out.WriteJSON("systeme/partages.json", shares())
	out.WriteJSON("systeme/lecteurs.json", drives())
	return ctx.Err()
}

func windowsDir() string {
	d, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		return `C:\Windows`
	}
	return d
}

type auditPolicyInfo struct {
	SubCategory windows.GUID
	Info        uint32
	Category    windows.GUID
}

var auditSubcats = []struct{ name, guid, events string }{
	{"Process Creation", "{0CCE922B-69AE-11D9-BED3-505054503030}", "4688"},
	{"Logon", "{0CCE9215-69AE-11D9-BED3-505054503030}", "4624, 4625"},
	{"Special Logon", "{0CCE921B-69AE-11D9-BED3-505054503030}", "4672"},
	{"Security System Extension", "{0CCE9211-69AE-11D9-BED3-505054503030}", "4697"},
	{"User Account Management", "{0CCE9235-69AE-11D9-BED3-505054503030}", "4720"},
	{"Security Group Management", "{0CCE9237-69AE-11D9-BED3-505054503030}", "4732"},
	{"Other Object Access Events", "{0CCE9227-69AE-11D9-BED3-505054503030}", "4698"},
	{"Audit Policy Change", "{0CCE922F-69AE-11D9-BED3-505054503030}", "4719"},
	{"Credential Validation", "{0CCE923F-69AE-11D9-BED3-505054503030}", "4776"},
}

func collectAudit() Audit {
	var a Audit
	guids := make([]windows.GUID, len(auditSubcats))
	for i, s := range auditSubcats {
		g, _ := windows.GUIDFromString(s.guid)
		guids[i] = g
	}
	var p *auditPolicyInfo
	r, _, e := procAuditQuerySystem.Call(uintptr(unsafe.Pointer(&guids[0])), uintptr(len(guids)), uintptr(unsafe.Pointer(&p)))
	if r == 0 || p == nil {
		a.Error = fmt.Sprintf("AuditQuerySystemPolicy: %v (administrator rights required)", e)
	} else {
		rows := unsafe.Slice(p, len(guids))
		for i, s := range auditSubcats {
			set := AuditSetting{Subcategory: s.name, GUID: s.guid, Events: s.events,
				Success: rows[i].Info&1 != 0, Failure: rows[i].Info&2 != 0}
			a.Subcategories = append(a.Subcategories, set)
			if i == 0 {
				a.ProcessCreationAudited = set.Success
			}
		}
		procAuditFree.Call(uintptr(unsafe.Pointer(p)))
	}
	if k, err := win.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit`); err == nil {
		a.CommandLineInEvents = win.Uint(k, "ProcessCreationIncludeCmdLine_Enabled") == 1
		k.Close()
	}
	if k, err := win.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Lsa`); err == nil {
		a.ForceSubcategoryOverride = win.Uint(k, "SCENoApplyLegacyAuditPolicy") == 1
		k.Close()
	}
	if k, err := win.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`); err == nil {
		a.ScriptBlockLogging = win.Uint(k, "EnableScriptBlockLogging") == 1
		k.Close()
	}
	for _, svc := range []string{"Sysmon64", "Sysmon", "SysmonDrv"} {
		if k, err := win.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+svc); err == nil {
			a.SysmonInstalled, a.SysmonService = true, svc
			k.Close()
			break
		}
	}
	return a
}

// Session is an interactive / RDP / service session.
type Session struct {
	ID         uint32 `json:"id"`
	Station    string `json:"station"`
	State      string `json:"state"`
	User       string `json:"user,omitempty"`
	Domain     string `json:"domain,omitempty"`
	Client     string `json:"client_name,omitempty"`
	ClientAddr string `json:"client_address,omitempty"`
	LogonTime  string `json:"logon_time,omitempty"`
}

var wtsStates = []string{"Active", "Connected", "ConnectQuery", "Shadow", "Disconnected", "Idle", "Listen", "Reset", "Down", "Init"}

func wtsString(id uint32, class uint32) string {
	var buf *uint16
	var n uint32
	r, _, _ := procWTSQuerySession.Call(0, uintptr(id), uintptr(class), uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n)))
	if r == 0 || buf == nil {
		return ""
	}
	defer procWTSFreeMemory.Call(uintptr(unsafe.Pointer(buf)))
	return windows.UTF16PtrToString(buf)
}

func wtsRaw(id uint32, class uint32) []byte {
	var buf *byte
	var n uint32
	r, _, _ := procWTSQuerySession.Call(0, uintptr(id), uintptr(class), uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n)))
	if r == 0 || buf == nil {
		return nil
	}
	defer procWTSFreeMemory.Call(uintptr(unsafe.Pointer(buf)))
	return append([]byte(nil), unsafe.Slice(buf, n)...)
}

func sessions() []Session {
	var info *windows.WTS_SESSION_INFO
	var count uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &info, &count); err != nil {
		return nil
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(info)))
	var out []Session
	for _, s := range unsafe.Slice(info, count) {
		st := Session{ID: s.SessionID, Station: windows.UTF16PtrToString(s.WindowStationName)}
		if int(s.State) < len(wtsStates) {
			st.State = wtsStates[s.State]
		}
		st.User = wtsString(s.SessionID, 5)             // WTSUserName
		st.Domain = wtsString(s.SessionID, 7)           // WTSDomainName
		st.Client = wtsString(s.SessionID, 10)          // WTSClientName
		if b := wtsRaw(s.SessionID, 14); len(b) >= 24 { // WTSClientAddress
			fam := uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
			if fam == 2 { // AF_INET: address at Address[2..5]
				st.ClientAddr = fmt.Sprintf("%d.%d.%d.%d", b[6], b[7], b[8], b[9])
			}
		}
		if b := wtsRaw(s.SessionID, 24); len(b) >= 216 { // WTSSessionInfo → LogonTime at offset 200
			ft := *(*uint64)(unsafe.Pointer(&b[200]))
			if t := win.FiletimeToTime(ft); win.PlausibleTime(t) {
				st.LogonTime = t.Format(time.RFC3339Nano)
			}
		}
		out = append(out, st)
	}
	return out
}

type shareInfo2 struct {
	Netname     *uint16
	Type        uint32
	Remark      *uint16
	Permissions uint32
	MaxUses     uint32
	CurrentUses uint32
	Path        *uint16
	Passwd      *uint16
}

type shareInfo1 struct {
	Netname *uint16
	Type    uint32
	Remark  *uint16
}

// Share is a local SMB share.
type Share struct {
	Name        string `json:"name"`
	Type        uint32 `json:"type"`
	Remark      string `json:"remark,omitempty"`
	Path        string `json:"path,omitempty"`
	CurrentUses uint32 `json:"current_uses,omitempty"`
}

func shares() []Share {
	var out []Share
	for _, level := range []uint32{2, 1} {
		var buf *byte
		var read, total, resume uint32
		r, _, _ := procNetShareEnum.Call(0, uintptr(level), uintptr(unsafe.Pointer(&buf)), 0xFFFFFFFF,
			uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
		if r != 0 || buf == nil {
			continue
		}
		if level == 2 {
			for _, s := range unsafe.Slice((*shareInfo2)(unsafe.Pointer(buf)), read) {
				out = append(out, Share{Name: windows.UTF16PtrToString(s.Netname), Type: s.Type,
					Remark: windows.UTF16PtrToString(s.Remark), Path: windows.UTF16PtrToString(s.Path), CurrentUses: s.CurrentUses})
			}
		} else {
			for _, s := range unsafe.Slice((*shareInfo1)(unsafe.Pointer(buf)), read) {
				out = append(out, Share{Name: windows.UTF16PtrToString(s.Netname), Type: s.Type, Remark: windows.UTF16PtrToString(s.Remark)})
			}
		}
		procNetApiBufferFree.Call(uintptr(unsafe.Pointer(buf)))
		break
	}
	return out
}

// Drive extends winutil.Drive with the remote path of network drives.
type Drive struct {
	winutil.Drive
	Remote string `json:"remote,omitempty"`
}

// MappedDrive is a persistent mapping from a user hive (HKU\<sid>\Network).
type MappedDrive struct {
	SID    string `json:"sid"`
	User   string `json:"user,omitempty"`
	Letter string `json:"letter"`
	Remote string `json:"remote_path"`
	User2  string `json:"connect_as,omitempty"`
}

func drives() map[string]any {
	var ds []Drive
	for _, d := range winutil.Drives() {
		x := Drive{Drive: d}
		if d.Type == "network" {
			buf := make([]uint16, 1024)
			n := uint32(len(buf))
			local := windows.StringToUTF16Ptr(strings.TrimRight(d.Root, `\`))
			if r, _, _ := procWNetGetConnection.Call(uintptr(unsafe.Pointer(local)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n))); r == 0 {
				x.Remote = windows.UTF16ToString(buf)
			}
		}
		ds = append(ds, x)
	}
	var mapped []MappedDrive
	for _, sid := range func() []string {
		k := registry.USERS
		n, _ := k.ReadSubKeyNames(-1)
		return n
	}() {
		if strings.HasSuffix(sid, "_Classes") {
			continue
		}
		nk, err := win.OpenKey(registry.USERS, sid+`\Network`)
		if err != nil {
			continue
		}
		for _, letter := range win.Subkeys(nk) {
			lk, err := win.OpenKey(nk, letter)
			if err != nil {
				continue
			}
			mapped = append(mapped, MappedDrive{SID: sid, User: win.SIDName(sid), Letter: letter,
				Remote: win.String(lk, "RemotePath"), User2: win.String(lk, "UserName")})
			lk.Close()
		}
		nk.Close()
	}
	return map[string]any{"volumes": ds, "persistent_mappings": mapped}
}
