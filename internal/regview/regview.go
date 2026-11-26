// Package regview abstracts read-only registry access so that the same
// persistence logic runs on the live registry and on offline hives.
package regview

import (
	"errors"
	"strings"
	"time"

	"github.com/maxb1906/scelle/internal/regf"
)

// Value is a decoded registry value.
type Value struct {
	Name string
	Type uint32
	Str  string   // REG_SZ / EXPAND_SZ / MULTI_SZ (joined)
	Strs []string // REG_MULTI_SZ
	Num  uint64   // REG_DWORD / QWORD
	Raw  []byte
}

// Key is a read-only registry key.
type Key interface {
	Name() string
	LastWrite() time.Time
	SubkeyNames() []string
	Subkey(name string) (Key, error)
	Values() []Value
	Close()
}

// ErrNotFound is returned for missing keys.
var ErrNotFound = errors.New("registry key not found")

// Open walks a backslash path.
func Open(k Key, path string) (Key, error) {
	cur := k
	opened := []Key{}
	for _, part := range strings.Split(strings.Trim(path, `\`), `\`) {
		if part == "" {
			continue
		}
		next, err := cur.Subkey(part)
		if err != nil {
			for _, o := range opened {
				o.Close()
			}
			return nil, err
		}
		opened = append(opened, next)
		cur = next
	}
	for _, o := range opened[:max(0, len(opened)-1)] {
		o.Close()
	}
	return cur, nil
}

// Get returns a value by name (case-insensitive).
func Get(k Key, name string) (Value, bool) {
	for _, v := range k.Values() {
		if strings.EqualFold(v.Name, name) {
			return v, true
		}
	}
	return Value{}, false
}

// Str returns a string value or "".
func Str(k Key, name string) string {
	v, _ := Get(k, name)
	return v.Str
}

// Num returns a numeric value or 0.
func Num(k Key, name string) uint64 {
	v, _ := Get(k, name)
	return v.Num
}

// --- offline hives ---

type hiveKey struct{ k *regf.Key }

// FromHive wraps the root of an offline hive.
func FromHive(h *regf.Hive) (Key, error) {
	r, err := h.Root()
	if err != nil {
		return nil, err
	}
	return hiveKey{r}, nil
}

func (h hiveKey) Name() string         { return h.k.Name }
func (h hiveKey) LastWrite() time.Time { return h.k.LastWrite }
func (h hiveKey) Close()               {}
func (h hiveKey) SubkeyNames() []string {
	subs, _ := h.k.Subkeys()
	out := make([]string, len(subs))
	for i, s := range subs {
		out[i] = s.Name
	}
	return out
}
func (h hiveKey) Subkey(name string) (Key, error) {
	s, err := h.k.Subkey(name)
	if err != nil {
		return nil, ErrNotFound
	}
	return hiveKey{s}, nil
}
func (h hiveKey) Values() []Value {
	vs, _ := h.k.Values()
	out := make([]Value, 0, len(vs))
	for _, v := range vs {
		x := Value{Name: v.Name, Type: v.Type, Raw: v.Data}
		switch v.Type {
		case regf.RegSZ, regf.RegExpandSZ, regf.RegLink:
			x.Str = v.String()
		case regf.RegMultiSZ:
			x.Strs = v.Strings()
			x.Str = strings.Join(x.Strs, " ")
		case regf.RegDWORD, regf.RegDWORDBE, regf.RegQWORD:
			x.Num = v.Uint()
		}
		out = append(out, x)
	}
	return out
}
