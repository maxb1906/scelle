//go:build windows

package regview

import (
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"

	"github.com/maxb1906/scelle/internal/win"
)

type liveKey struct {
	k    registry.Key
	name string
	own  bool
}

// Live opens a live key read-only (64-bit view).
func Live(root registry.Key, path string) (Key, error) {
	k, err := win.OpenKey(root, path)
	if err != nil {
		return nil, ErrNotFound
	}
	parts := strings.Split(path, `\`)
	return &liveKey{k: k, name: parts[len(parts)-1], own: true}, nil
}

func (l *liveKey) Name() string         { return l.name }
func (l *liveKey) LastWrite() time.Time { return win.LastWrite(l.k) }
func (l *liveKey) Close() {
	if l.own {
		l.k.Close()
		l.own = false
	}
}
func (l *liveKey) SubkeyNames() []string { return win.Subkeys(l.k) }
func (l *liveKey) Subkey(name string) (Key, error) {
	k, err := win.OpenKey(l.k, name)
	if err != nil {
		return nil, ErrNotFound
	}
	return &liveKey{k: k, name: name, own: true}, nil
}
func (l *liveKey) Values() []Value {
	vs, _ := win.ReadValues(l.k)
	out := make([]Value, 0, len(vs))
	for _, v := range vs {
		x := Value{Name: v.Name}
		switch d := v.Data.(type) {
		case string:
			x.Str = d
			x.Type = 1
			if v.Type == "REG_EXPAND_SZ" {
				x.Type = 2
			}
		case []string:
			x.Strs, x.Str, x.Type = d, strings.Join(d, " "), 7
		case uint64:
			x.Num, x.Type = d, 4
			if v.Type == "REG_QWORD" {
				x.Type = 11
			}
		case []byte:
			x.Raw, x.Type = d, 3
		}
		out = append(out, x)
	}
	return out
}
