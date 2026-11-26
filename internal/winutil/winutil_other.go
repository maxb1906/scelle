//go:build !windows

package winutil

import (
	"errors"
	"os"
)

func IsElevated() bool { return os.Geteuid() == 0 }

func EnablePrivileges(names ...string) ([]string, error) { return nil, nil }

// OnSystemVolume reports whether path lives on the system volume.
func OnSystemVolume(path string) (bool, error) { return false, nil }

func SystemDrive() string { return "/" }

func RelaunchElevated(args []string) error { return errors.New("not supported on this platform") }

func AttachParentConsole() {}

// Drive describes a candidate output volume.
type Drive struct {
	Root      string `json:"root"`
	Label     string `json:"label"`
	Type      string `json:"type"`
	FreeBytes uint64 `json:"freeBytes"`
	System    bool   `json:"system"`
}

func Drives() []Drive { return []Drive{{Root: os.TempDir(), Label: "tmp", Type: "fixed"}} }

func MessageBox(title, text string, yesNo bool) bool { return true }
