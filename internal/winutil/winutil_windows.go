//go:build windows

package winutil

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func init() {
	// Never show "no disk in drive" / critical-error dialogs (empty card readers,
	// disconnected network drives): they would block an unattended collection.
	// Process-level setting, nothing persistent.
	windows.SetErrorMode(windows.SEM_FAILCRITICALERRORS | windows.SEM_NOOPENFILEERRORBOX)
}

// IsElevated reports whether the current process token is elevated.
func IsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// EnablePrivileges enables privileges on the process token and returns those that succeeded.
func EnablePrivileges(names ...string) ([]string, error) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(),
		windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return nil, err
	}
	defer tok.Close()
	var ok []string
	var lastErr error
	for _, n := range names {
		var luid windows.LUID
		if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr(n), &luid); err != nil {
			lastErr = err
			continue
		}
		tp := windows.Tokenprivileges{PrivilegeCount: 1}
		tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
		err := windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil)
		if err == nil {
			// AdjustTokenPrivileges succeeds with ERROR_NOT_ALL_ASSIGNED.
			if e := windows.GetLastError(); e == windows.ERROR_NOT_ALL_ASSIGNED {
				lastErr = e
				continue
			}
			ok = append(ok, n)
		} else {
			lastErr = err
		}
	}
	return ok, lastErr
}

// SystemDrive returns e.g. "C:\".
func SystemDrive() string {
	d := os.Getenv("SystemDrive")
	if d == "" {
		d = "C:"
	}
	return strings.TrimRight(d, `\`) + `\`
}

func volumeOf(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = p
	}
	buf := make([]uint16, windows.MAX_PATH+1)
	// The path may not exist yet: walk up to an existing parent.
	for q := abs; ; q = filepath.Dir(q) {
		if err := windows.GetVolumePathName(windows.StringToUTF16Ptr(q), &buf[0], uint32(len(buf))); err == nil {
			return strings.ToUpper(windows.UTF16ToString(buf))
		}
		if filepath.Dir(q) == q {
			break
		}
	}
	return strings.ToUpper(filepath.VolumeName(abs) + `\`)
}

// OnSystemVolume reports whether path lives on the system volume.
func OnSystemVolume(p string) (bool, error) {
	sys := volumeOf(SystemDrive())
	return volumeOf(p) == sys, nil
}

// RelaunchElevated restarts the executable through UAC with the same arguments.
func RelaunchElevated(args []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	var q []string
	for _, a := range args {
		q = append(q, syscall.EscapeArg(a))
	}
	cwd, _ := os.Getwd()
	return windows.ShellExecute(0, windows.StringToUTF16Ptr("runas"), windows.StringToUTF16Ptr(exe),
		windows.StringToUTF16Ptr(strings.Join(q, " ")), windows.StringToUTF16Ptr(cwd), windows.SW_NORMAL)
}

var (
	kernel32          = windows.NewLazySystemDLL("kernel32.dll")
	procAttachConsole = kernel32.NewProc("AttachConsole")
	procGetDiskFree   = kernel32.NewProc("GetDiskFreeSpaceExW")
	user32            = windows.NewLazySystemDLL("user32.dll")
	procMessageBox    = user32.NewProc("MessageBoxW")
)

// AttachParentConsole lets the GUI-subsystem binary print to the console it was started from.
func AttachParentConsole() {
	const attachParent = ^uint32(0) // ATTACH_PARENT_PROCESS
	r, _, _ := procAttachConsole.Call(uintptr(attachParent))
	if r == 0 {
		return
	}
	if f, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
		os.Stdout, os.Stderr = f, f
	}
	if f, err := os.OpenFile("CONIN$", os.O_RDONLY, 0); err == nil {
		os.Stdin = f
	}
}

// Drive describes a candidate output volume.
type Drive struct {
	Root      string `json:"root"`
	Label     string `json:"label"`
	Type      string `json:"type"`
	FreeBytes uint64 `json:"freeBytes"`
	System    bool   `json:"system"`
}

// Drives lists mounted drive letters.
func Drives() []Drive {
	buf := make([]uint16, 512)
	n, err := windows.GetLogicalDriveStrings(uint32(len(buf)), &buf[0])
	if err != nil {
		return nil
	}
	sys := volumeOf(SystemDrive())
	var out []Drive
	start := 0
	for i := 0; i < int(n); i++ {
		if buf[i] != 0 {
			continue
		}
		root := windows.UTF16ToString(buf[start:i])
		start = i + 1
		if root == "" {
			continue
		}
		p := windows.StringToUTF16Ptr(root)
		d := Drive{Root: root, System: strings.ToUpper(root) == sys}
		switch windows.GetDriveType(p) {
		case windows.DRIVE_REMOVABLE:
			d.Type = "removable"
		case windows.DRIVE_FIXED:
			d.Type = "fixed"
		case windows.DRIVE_REMOTE:
			d.Type = "network"
		case windows.DRIVE_CDROM:
			continue
		default:
			d.Type = "other"
		}
		label := make([]uint16, 261)
		fs := make([]uint16, 261)
		if windows.GetVolumeInformation(p, &label[0], uint32(len(label)), nil, nil, nil, &fs[0], uint32(len(fs))) == nil {
			d.Label = windows.UTF16ToString(label)
		}
		var free uint64
		procGetDiskFree.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&free)), 0, 0)
		d.FreeBytes = free
		out = append(out, d)
	}
	return out
}

// MessageBox shows a native dialog (used before WebView2 starts). Returns true on OK/Yes.
func MessageBox(title, text string, yesNo bool) bool {
	flags := uintptr(0x40) // MB_ICONINFORMATION
	if yesNo {
		flags = 0x04 | 0x30 // MB_YESNO | MB_ICONWARNING
	}
	r, _, _ := procMessageBox.Call(0, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(text))),
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(title))), flags)
	return r == 1 || r == 6 // IDOK, IDYES
}
