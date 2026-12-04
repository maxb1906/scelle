// Package linuxfs reads the analysed Linux system (/proc, /etc, /home, /var)
// below an optional root (SCELLE_PROCROOT) so that the Linux collectors can
// be tested on fixture trees. Read-only: nothing here opens for writing.
package linuxfs

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Root returns the fixture root ("" on a real system).
func Root() string { return os.Getenv("SCELLE_PROCROOT") }

// P maps an absolute path of the analysed system to the local path.
func P(p string) string {
	if r := Root(); r != "" {
		return filepath.Join(r, p)
	}
	return p
}

// ReadFile reads a file of the analysed system.
func ReadFile(p string) ([]byte, error) { return os.ReadFile(P(p)) }

// ReadString reads a small file and trims it.
func ReadString(p string) string {
	b, err := ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// Readlink reads a symbolic link of the analysed system.
func Readlink(p string) (string, error) { return os.Readlink(P(p)) }

// Stat stats a path of the analysed system.
func Stat(p string) (os.FileInfo, error) { return os.Stat(P(p)) }

// Glob expands a pattern on the analysed system; results are system paths.
func Glob(pattern string) []string {
	m, _ := filepath.Glob(P(pattern))
	r := Root()
	out := make([]string, 0, len(m))
	for _, x := range m {
		if r != "" {
			x = "/" + strings.TrimPrefix(strings.TrimPrefix(x, r), "/")
		}
		out = append(out, x)
	}
	sort.Strings(out)
	return out
}

// Lines returns the non-empty lines of a file.
func Lines(p string) []string {
	b, err := ReadFile(p)
	if err != nil {
		return nil
	}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// Homes returns /root and the directories under /home.
func Homes() []string {
	h := []string{"/root"}
	for _, d := range Glob("/home/*") {
		if fi, err := Stat(d); err == nil && fi.IsDir() {
			h = append(h, d)
		}
	}
	return h
}

// SuspiciousDir reports executables or scripts living in world-writable
// temporary locations.
func SuspiciousDir(p string) bool {
	for _, d := range []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/"} {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	return false
}
