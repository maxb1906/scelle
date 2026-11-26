//go:build windows

package win

import (
	"errors"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// KeyRead is the only access mask used to open registry keys.
const KeyRead = registry.READ | registry.WOW64_64KEY

// OpenKey opens a registry key read-only (64-bit view).
func OpenKey(root registry.Key, path string) (registry.Key, error) {
	return registry.OpenKey(root, path, KeyRead)
}

// OpenKey32 opens the 32-bit view.
func OpenKey32(root registry.Key, path string) (registry.Key, error) {
	return registry.OpenKey(root, path, registry.READ|registry.WOW64_32KEY)
}

// Value is a decoded registry value.
type Value struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Data any    `json:"data"`
}

// LastWrite returns the key LastWrite time.
func LastWrite(k registry.Key) time.Time {
	st, err := k.Stat()
	if err != nil {
		return time.Time{}
	}
	return st.ModTime().UTC()
}

// ReadValues decodes every value of a key.
func ReadValues(k registry.Key) ([]Value, error) {
	names, err := k.ReadValueNames(-1)
	if err != nil {
		return nil, err
	}
	out := make([]Value, 0, len(names))
	for _, n := range names {
		out = append(out, ReadValue(k, n))
	}
	return out, nil
}

// ReadValue decodes a single value.
func ReadValue(k registry.Key, name string) Value {
	v := Value{Name: name}
	_, typ, err := k.GetValue(name, nil)
	if err != nil && !errors.Is(err, registry.ErrShortBuffer) {
		v.Type, v.Data = "error", err.Error()
		return v
	}
	switch typ {
	case registry.SZ, registry.EXPAND_SZ:
		s, _, _ := k.GetStringValue(name)
		v.Type, v.Data = map[uint32]string{registry.SZ: "REG_SZ", registry.EXPAND_SZ: "REG_EXPAND_SZ"}[typ], s
	case registry.MULTI_SZ:
		s, _, _ := k.GetStringsValue(name)
		v.Type, v.Data = "REG_MULTI_SZ", s
	case registry.DWORD, registry.QWORD:
		n, _, _ := k.GetIntegerValue(name)
		v.Type, v.Data = map[uint32]string{registry.DWORD: "REG_DWORD", registry.QWORD: "REG_QWORD"}[typ], n
	default:
		b, _, _ := k.GetBinaryValue(name)
		if b == nil {
			buf := make([]byte, 1<<16)
			n, _, e := k.GetValue(name, buf)
			if e == nil {
				b = buf[:n]
			}
		}
		v.Type, v.Data = "REG_BINARY", b
	}
	return v
}

// String reads a string value ("" if absent).
func String(k registry.Key, name string) string {
	s, _, err := k.GetStringValue(name)
	if err != nil {
		if ss, _, err := k.GetStringsValue(name); err == nil {
			return strings.Join(ss, " ")
		}
		return ""
	}
	return s
}

// Uint reads an integer value (0 if absent).
func Uint(k registry.Key, name string) uint64 {
	n, _, _ := k.GetIntegerValue(name)
	return n
}

// Subkeys lists subkey names.
func Subkeys(k registry.Key) []string {
	n, _ := k.ReadSubKeyNames(-1)
	return n
}

var (
	sidMu    sync.Mutex
	sidCache = map[string]string{}
)

// SIDName resolves a SID string to DOMAIN\user (cached, local lookup only).
func SIDName(sid string) string {
	sidMu.Lock()
	defer sidMu.Unlock()
	if n, ok := sidCache[sid]; ok {
		return n
	}
	name := ""
	if s, err := windows.StringToSid(sid); err == nil {
		if acc, dom, _, err := s.LookupAccount(""); err == nil {
			name = acc
			if dom != "" {
				name = dom + `\` + acc
			}
		}
	}
	sidCache[sid] = name
	return name
}

// TokenUser returns the user SID string and name of a token.
func TokenUser(t windows.Token) (sid, name string) {
	u, err := t.GetTokenUser()
	if err != nil {
		return "", ""
	}
	sid = u.User.Sid.String()
	return sid, SIDName(sid)
}

// TokenIntegrity returns Low/Medium/High/System.
func TokenIntegrity(t windows.Token) string {
	var n uint32
	windows.GetTokenInformation(t, windows.TokenIntegrityLevel, nil, 0, &n)
	if n == 0 {
		return ""
	}
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(t, windows.TokenIntegrityLevel, &buf[0], n, &n); err != nil {
		return ""
	}
	tml := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&buf[0]))
	sid := tml.Label.Sid
	cnt := sid.SubAuthorityCount()
	if cnt == 0 {
		return ""
	}
	rid := sid.SubAuthority(uint32(cnt - 1))
	switch {
	case rid >= 0x4000:
		return "System"
	case rid >= 0x3000:
		return "High"
	case rid >= 0x2000:
		return "Medium"
	case rid >= 0x1000:
		return "Low"
	}
	return "Untrusted"
}

// ExpandEnv expands %VAR% with the collector's environment.
func ExpandEnv(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	out, err := registry.ExpandString(s)
	if err != nil {
		return s
	}
	return out
}

// UserProfiles lists SID → profile path from ProfileList (all accounts with a profile).
func UserProfiles() map[string]string {
	out := map[string]string{}
	k, err := OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`)
	if err != nil {
		return out
	}
	defer k.Close()
	for _, sid := range Subkeys(k) {
		sk, err := OpenKey(k, sid)
		if err != nil {
			continue
		}
		if p := ExpandEnv(String(sk, "ProfileImagePath")); p != "" {
			out[sid] = p
		}
		sk.Close()
	}
	return out
}
