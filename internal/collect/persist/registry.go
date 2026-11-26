package persist

import (
	"fmt"
	"strings"

	"github.com/maxb1906/scelle/internal/regview"
	"github.com/maxb1906/scelle/internal/timeline"
)

// Hive is a registry root to inspect: HKLM\SOFTWARE or a user's hive root.
type Hive struct {
	Software regview.Key // SOFTWARE (machine) or <user hive>\Software
	Label    string      // HKLM\SOFTWARE or HKU\<sid>\Software (or NTUSER.DAT path)
	User     string
	Machine  bool
	Vars     map[string]string
	Exists   func(string) bool
}

var runPaths = []struct{ path, mech string }{
	{`Microsoft\Windows\CurrentVersion\Run`, "run"},
	{`Microsoft\Windows\CurrentVersion\RunOnce`, "runonce"},
	{`Microsoft\Windows\CurrentVersion\RunServices`, "runservices"},
	{`Microsoft\Windows\CurrentVersion\RunServicesOnce`, "runservicesonce"},
	{`Microsoft\Windows\CurrentVersion\Policies\Explorer\Run`, "policies_run"},
	{`Wow6432Node\Microsoft\Windows\CurrentVersion\Run`, "run"},
	{`Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce`, "runonce"},
	{`Wow6432Node\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run`, "policies_run"},
}

func (h Hive) entry(mech, loc, name, cmd string, k regview.Key) Entry {
	e := Entry{Mechanism: mech, Location: h.Label + `\` + loc, Name: name, Command: cmd, User: h.User, LastWrite: k.LastWrite()}
	e.Image, e.Payload = Resolve(cmd, h.Vars, h.Exists)
	return e
}

// RegistryEntries extracts Run keys, Winlogon, IFEO, AppInit, Command Processor and Active Setup entries.
func RegistryEntries(h Hive) []Entry {
	var out []Entry
	sw := h.Software
	for _, rp := range runPaths {
		k, err := regview.Open(sw, rp.path)
		if err != nil {
			continue
		}
		for _, v := range k.Values() {
			if v.Str == "" && v.Name == "" {
				continue
			}
			out = append(out, h.entry(rp.mech, rp.path, v.Name, v.Str, k))
		}
		k.Close()
	}
	// RunOnceEx: HKLM\...\RunOnceEx\<nnn>\<values>
	for _, base := range []string{`Microsoft\Windows\CurrentVersion\RunOnceEx`, `Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx`} {
		k, err := regview.Open(sw, base)
		if err != nil {
			continue
		}
		for _, sub := range k.SubkeyNames() {
			sk, err := k.Subkey(sub)
			if err != nil {
				continue
			}
			for _, v := range sk.Values() {
				if v.Str != "" {
					out = append(out, h.entry("runonceex", base+`\`+sub, v.Name, v.Str, sk))
				}
			}
			sk.Close()
		}
		k.Close()
	}

	// Winlogon.
	if k, err := regview.Open(sw, `Microsoft\Windows NT\CurrentVersion\Winlogon`); err == nil {
		for _, v := range k.Values() {
			switch strings.ToLower(v.Name) {
			case "userinit", "shell", "taskman", "appsetup", "vmapplet", "gpextensions":
			default:
				continue
			}
			e := h.entry("winlogon", `Microsoft\Windows NT\CurrentVersion\Winlogon`, v.Name, v.Str, k)
			if !defaultWinlogon(v.Name, v.Str, h.Machine) {
				e.Flag(timeline.Suspicious, "Valeur Winlogon "+v.Name+" différente de la valeur par défaut")
			}
			out = append(out, e)
		}
		if nk, err := k.Subkey("Notify"); err == nil {
			for _, sub := range nk.SubkeyNames() {
				if sk, err := nk.Subkey(sub); err == nil {
					dll := regview.Str(sk, "DLLName")
					e := h.entry("winlogon_notify", `Microsoft\Windows NT\CurrentVersion\Winlogon\Notify\`+sub, sub, dll, sk)
					e.Flag(timeline.ToCheck, "Paquet de notification Winlogon (mécanisme hérité)")
					out = append(out, e)
					sk.Close()
				}
			}
			nk.Close()
		}
		k.Close()
	}

	// Legacy Windows\Load / Run and AppInit_DLLs.
	if k, err := regview.Open(sw, `Microsoft\Windows NT\CurrentVersion\Windows`); err == nil {
		for _, name := range []string{"Load", "Run"} {
			if s := regview.Str(k, name); strings.TrimSpace(s) != "" {
				e := h.entry("windows_"+strings.ToLower(name), `Microsoft\Windows NT\CurrentVersion\Windows`, name, s, k)
				e.Flag(timeline.Suspicious, "Valeur Windows\\"+name+" (mécanisme hérité rarement légitime)")
				out = append(out, e)
			}
		}
		if s := regview.Str(k, "AppInit_DLLs"); strings.TrimSpace(s) != "" {
			e := h.entry("appinit_dlls", `Microsoft\Windows NT\CurrentVersion\Windows`, "AppInit_DLLs", s, k)
			e.Image, e.Payload = NormalisePath(strings.Fields(strings.ReplaceAll(s, ",", " "))[0], h.Vars), ""
			if regview.Num(k, "LoadAppInit_DLLs") == 1 {
				e.Flag(timeline.Suspicious, "AppInit_DLLs actif (DLL injectée dans chaque processus GUI)")
			} else {
				e.Flag(timeline.ToCheck, "AppInit_DLLs renseigné (LoadAppInit_DLLs désactivé)")
			}
			out = append(out, e)
		}
		k.Close()
	}

	// Command Processor AutoRun.
	for _, p := range []string{`Microsoft\Command Processor`, `Wow6432Node\Microsoft\Command Processor`} {
		if k, err := regview.Open(sw, p); err == nil {
			if s := regview.Str(k, "AutoRun"); s != "" {
				e := h.entry("cmd_autorun", p, "AutoRun", s, k)
				e.Flag(timeline.Suspicious, "AutoRun de cmd.exe (exécuté à chaque invite de commandes)")
				out = append(out, e)
			}
			k.Close()
		}
	}

	if h.Machine {
		out = append(out, ifeo(h)...)
		out = append(out, activeSetup(h)...)
	}
	return out
}

func defaultWinlogon(name, val string, machine bool) bool {
	v := strings.ToLower(strings.TrimSpace(val))
	switch strings.ToLower(name) {
	case "userinit":
		v = strings.TrimSuffix(v, ",")
		return v == `c:\windows\system32\userinit.exe` || v == "userinit.exe" || v == `%systemroot%\system32\userinit.exe`
	case "shell":
		return v == "explorer.exe" || v == `c:\windows\explorer.exe` || (!machine && v == "")
	case "taskman", "appsetup", "vmapplet", "gpextensions":
		return true
	}
	return false
}

func ifeo(h Hive) []Entry {
	var out []Entry
	for _, base := range []string{`Microsoft\Windows NT\CurrentVersion\Image File Execution Options`, `Wow6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`} {
		k, err := regview.Open(h.Software, base)
		if err != nil {
			continue
		}
		for _, exe := range k.SubkeyNames() {
			sk, err := k.Subkey(exe)
			if err != nil {
				continue
			}
			if dbg := regview.Str(sk, "Debugger"); dbg != "" {
				e := h.entry("ifeo_debugger", base+`\`+exe, exe, dbg, sk)
				e.Flag(timeline.Suspicious, "Debugger IFEO : "+exe+" lance "+dbg)
				out = append(out, e)
			}
			if gf := regview.Num(sk, "GlobalFlag"); gf&0x200 != 0 {
				e := Entry{Mechanism: "ifeo_globalflag", Location: h.Label + `\` + base + `\` + exe, Name: exe,
					Command: fmt.Sprintf("GlobalFlag=0x%x", gf), LastWrite: sk.LastWrite()}
				e.Flag(timeline.ToCheck, "GlobalFlag FLG_MONITOR_SILENT_PROCESS_EXIT")
				out = append(out, e)
			}
			sk.Close()
		}
		k.Close()
	}
	if k, err := regview.Open(h.Software, `Microsoft\Windows NT\CurrentVersion\SilentProcessExit`); err == nil {
		for _, exe := range k.SubkeyNames() {
			if sk, err := k.Subkey(exe); err == nil {
				if mp := regview.Str(sk, "MonitorProcess"); mp != "" {
					e := h.entry("silent_process_exit", `Microsoft\Windows NT\CurrentVersion\SilentProcessExit\`+exe, exe, mp, sk)
					e.Flag(timeline.Suspicious, "SilentProcessExit : "+mp+" lancé à la fin de "+exe)
					out = append(out, e)
				}
				sk.Close()
			}
		}
		k.Close()
	}
	return out
}

func activeSetup(h Hive) []Entry {
	var out []Entry
	for _, base := range []string{`Microsoft\Active Setup\Installed Components`, `Wow6432Node\Microsoft\Active Setup\Installed Components`} {
		k, err := regview.Open(h.Software, base)
		if err != nil {
			continue
		}
		for _, id := range k.SubkeyNames() {
			sk, err := k.Subkey(id)
			if err != nil {
				continue
			}
			if sp := regview.Str(sk, "StubPath"); sp != "" {
				e := h.entry("active_setup", base+`\`+id, id, sp, sk)
				if n := regview.Str(sk, ""); n != "" {
					e.Extra = map[string]any{"component": n}
				}
				out = append(out, e)
			}
			sk.Close()
		}
		k.Close()
	}
	return out
}
