// Package regf parses offline Windows registry hives (regf format) such as
// NTUSER.DAT, Amcache.hve or SYSTEM, from an in-memory copy. It never
// modifies its input and is defensive against corrupted hives.
//
// Transaction logs (.LOG1/.LOG2) are not replayed: a "dirty" hive is
// reported through Hive.Dirty so that the caller can mention it.
package regf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"
)

// Value types.
const (
	RegNone     = 0
	RegSZ       = 1
	RegExpandSZ = 2
	RegBinary   = 3
	RegDWORD    = 4
	RegDWORDBE  = 5
	RegLink     = 6
	RegMultiSZ  = 7
	RegQWORD    = 11
)

const hbinStart = 4096

var (
	ErrNotHive  = errors.New("regf: not a registry hive")
	ErrNotFound = errors.New("regf: key or value not found")
	errBounds   = errors.New("regf: cell out of bounds")
)

var le = binary.LittleEndian

// Hive is a parsed hive.
type Hive struct {
	b         []byte
	root      uint32
	LastWrite time.Time
	// Dirty is true when the primary sequence numbers differ (unreplayed log).
	Dirty bool
	Minor uint32
	Name  string
}

// Open parses the base block.
func Open(b []byte) (*Hive, error) {
	if len(b) < hbinStart+32 || string(b[:4]) != "regf" {
		return nil, ErrNotHive
	}
	h := &Hive{b: b}
	h.Dirty = le.Uint32(b[4:]) != le.Uint32(b[8:])
	h.LastWrite = filetime(le.Uint64(b[12:]))
	h.Minor = le.Uint32(b[24:])
	h.root = le.Uint32(b[36:])
	h.Name = utf16z(b[48 : 48+64])
	return h, nil
}

func filetime(ft uint64) time.Time {
	const epochDiff = 116444736000000000
	if ft < epochDiff {
		return time.Time{}
	}
	return time.Unix(0, 0).Add(time.Duration(ft-epochDiff) * 100).UTC()
}

func utf16z(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		c := le.Uint16(b[i:])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}

func utf16s(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = le.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

func latin1(b []byte) string {
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

// cell returns the payload of the cell at a hive-bin relative offset.
func (h *Hive) cell(off uint32) ([]byte, error) {
	if off == 0xFFFFFFFF {
		return nil, errBounds
	}
	p := int64(hbinStart) + int64(off)
	if p+4 > int64(len(h.b)) || p < hbinStart {
		return nil, errBounds
	}
	size := int32(le.Uint32(h.b[p:]))
	if size < 0 {
		size = -size
	}
	if size < 4 || p+int64(size) > int64(len(h.b)) {
		return nil, errBounds
	}
	return h.b[p+4 : p+int64(size)], nil
}

// Key is a registry key (nk record).
type Key struct {
	h         *Hive
	off       uint32
	Name      string
	LastWrite time.Time
	nSub      uint32
	subList   uint32
	nVal      uint32
	valList   uint32
	classOff  uint32
	classLen  uint16
}

func (h *Hive) key(off uint32) (*Key, error) {
	c, err := h.cell(off)
	if err != nil {
		return nil, err
	}
	if len(c) < 76 || string(c[:2]) != "nk" {
		return nil, fmt.Errorf("regf: bad nk at 0x%x", off)
	}
	flags := le.Uint16(c[2:])
	nl := int(le.Uint16(c[72:]))
	if 76+nl > len(c) {
		return nil, fmt.Errorf("regf: bad nk name at 0x%x", off)
	}
	k := &Key{h: h, off: off, LastWrite: filetime(le.Uint64(c[4:])),
		nSub: le.Uint32(c[20:]), subList: le.Uint32(c[28:]), nVal: le.Uint32(c[36:]), valList: le.Uint32(c[40:]),
		classOff: le.Uint32(c[48:]), classLen: le.Uint16(c[74:])}
	if flags&0x20 != 0 {
		k.Name = latin1(c[76 : 76+nl])
	} else {
		k.Name = utf16s(c[76 : 76+nl])
	}
	return k, nil
}

// Root returns the root key.
func (h *Hive) Root() (*Key, error) { return h.key(h.root) }

// Class returns the key class name (used by some artefacts, e.g. LSA keys).
func (k *Key) Class() string {
	if k.classLen == 0 {
		return ""
	}
	c, err := k.h.cell(k.classOff)
	if err != nil || int(k.classLen) > len(c) {
		return ""
	}
	return utf16s(c[:k.classLen])
}

// Subkeys lists direct subkeys.
func (k *Key) Subkeys() ([]*Key, error) {
	if k.nSub == 0 {
		return nil, nil
	}
	var offs []uint32
	if err := k.h.collectList(k.subList, &offs, 0); err != nil {
		return nil, err
	}
	out := make([]*Key, 0, len(offs))
	for _, o := range offs {
		sk, err := k.h.key(o)
		if err != nil {
			continue
		}
		out = append(out, sk)
	}
	return out, nil
}

func (h *Hive) collectList(off uint32, out *[]uint32, depth int) error {
	if depth > 8 {
		return errors.New("regf: subkey list too deep")
	}
	c, err := h.cell(off)
	if err != nil || len(c) < 4 {
		return errBounds
	}
	n := int(le.Uint16(c[2:]))
	switch string(c[:2]) {
	case "lf", "lh":
		if 4+n*8 > len(c) {
			return errBounds
		}
		for i := 0; i < n; i++ {
			*out = append(*out, le.Uint32(c[4+i*8:]))
		}
	case "li":
		if 4+n*4 > len(c) {
			return errBounds
		}
		for i := 0; i < n; i++ {
			*out = append(*out, le.Uint32(c[4+i*4:]))
		}
	case "ri":
		if 4+n*4 > len(c) {
			return errBounds
		}
		for i := 0; i < n; i++ {
			if err := h.collectList(le.Uint32(c[4+i*4:]), out, depth+1); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("regf: unknown subkey list %q", c[:2])
	}
	return nil
}

// Subkey finds a direct subkey (case-insensitive).
func (k *Key) Subkey(name string) (*Key, error) {
	subs, err := k.Subkeys()
	if err != nil {
		return nil, err
	}
	for _, s := range subs {
		if strings.EqualFold(s.Name, name) {
			return s, nil
		}
	}
	return nil, ErrNotFound
}

// Open walks a backslash-separated path from k.
func (k *Key) Open(path string) (*Key, error) {
	cur := k
	for _, part := range strings.Split(strings.Trim(path, `\`), `\`) {
		if part == "" {
			continue
		}
		next, err := cur.Subkey(part)
		if err != nil {
			return nil, fmt.Errorf("%w: %s", err, path)
		}
		cur = next
	}
	return cur, nil
}

// Value is a registry value.
type Value struct {
	Name string
	Type uint32
	Data []byte
}

// Values lists the key values.
func (k *Key) Values() ([]Value, error) {
	if k.nVal == 0 {
		return nil, nil
	}
	c, err := k.h.cell(k.valList)
	if err != nil {
		return nil, err
	}
	n := int(k.nVal)
	if n*4 > len(c) {
		n = len(c) / 4
	}
	out := make([]Value, 0, n)
	for i := 0; i < n; i++ {
		v, err := k.h.value(le.Uint32(c[i*4:]))
		if err != nil {
			continue
		}
		out = append(out, v)
	}
	return out, nil
}

// Value returns a value by name ("" = default value).
func (k *Key) Value(name string) (Value, error) {
	vs, err := k.Values()
	if err != nil {
		return Value{}, err
	}
	for _, v := range vs {
		if strings.EqualFold(v.Name, name) {
			return v, nil
		}
	}
	return Value{}, ErrNotFound
}

func (h *Hive) value(off uint32) (Value, error) {
	c, err := h.cell(off)
	if err != nil {
		return Value{}, err
	}
	if len(c) < 20 || string(c[:2]) != "vk" {
		return Value{}, fmt.Errorf("regf: bad vk at 0x%x", off)
	}
	nl := int(le.Uint16(c[2:]))
	size := le.Uint32(c[4:])
	dataOff := le.Uint32(c[8:])
	v := Value{Type: le.Uint32(c[12:])}
	flags := le.Uint16(c[16:])
	if 20+nl > len(c) {
		return Value{}, errBounds
	}
	if flags&1 != 0 {
		v.Name = latin1(c[20 : 20+nl])
	} else {
		v.Name = utf16s(c[20 : 20+nl])
	}
	inline := size&0x80000000 != 0
	size &= 0x7FFFFFFF
	switch {
	case inline:
		if size > 4 {
			size = 4
		}
		var b [4]byte
		le.PutUint32(b[:], dataOff)
		v.Data = append([]byte(nil), b[:size]...)
	case size == 0:
	default:
		d, err := h.cell(dataOff)
		if err != nil {
			return v, err
		}
		if len(d) >= 4 && string(d[:2]) == "db" && size > 16344 {
			v.Data, err = h.bigData(d, size)
			if err != nil {
				return v, err
			}
		} else {
			if int(size) > len(d) {
				size = uint32(len(d))
			}
			v.Data = d[:size]
		}
	}
	return v, nil
}

func (h *Hive) bigData(db []byte, size uint32) ([]byte, error) {
	n := int(le.Uint16(db[2:]))
	list, err := h.cell(le.Uint32(db[4:]))
	if err != nil || n*4 > len(list) {
		return nil, errBounds
	}
	out := make([]byte, 0, size)
	for i := 0; i < n && uint32(len(out)) < size; i++ {
		seg, err := h.cell(le.Uint32(list[i*4:]))
		if err != nil {
			return nil, err
		}
		need := int(size) - len(out)
		if need > 16344 {
			need = 16344
		}
		if need > len(seg) {
			need = len(seg)
		}
		out = append(out, seg[:need]...)
	}
	return out, nil
}

// String decodes REG_SZ / REG_EXPAND_SZ (and tolerates other types).
func (v Value) String() string {
	switch v.Type {
	case RegDWORD, RegQWORD:
		return fmt.Sprint(v.Uint())
	case RegMultiSZ:
		return strings.Join(v.Strings(), " ")
	case RegSZ, RegExpandSZ, RegLink:
		return utf16z(v.Data)
	}
	if len(v.Data) >= 2 && len(v.Data)%2 == 0 {
		return utf16z(v.Data)
	}
	return string(v.Data)
}

// Strings decodes REG_MULTI_SZ.
func (v Value) Strings() []string {
	var out []string
	for _, s := range strings.Split(utf16s(v.Data), "\x00") {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// Uint decodes REG_DWORD / REG_QWORD (little-endian).
func (v Value) Uint() uint64 {
	switch {
	case len(v.Data) >= 8:
		return le.Uint64(v.Data)
	case len(v.Data) >= 4:
		if v.Type == RegDWORDBE {
			return uint64(binary.BigEndian.Uint32(v.Data))
		}
		return uint64(le.Uint32(v.Data))
	case len(v.Data) >= 2:
		return uint64(le.Uint16(v.Data))
	case len(v.Data) == 1:
		return uint64(v.Data[0])
	}
	return 0
}

// Walk visits k and every descendant (depth-first) until f returns false.
func (k *Key) Walk(f func(path string, k *Key) bool) {
	var rec func(p string, k *Key, depth int) bool
	rec = func(p string, k *Key, depth int) bool {
		if !f(p, k) || depth > 512 {
			return false
		}
		subs, _ := k.Subkeys()
		for _, s := range subs {
			if !rec(p+`\`+s.Name, s, depth+1) {
				return false
			}
		}
		return true
	}
	rec(k.Name, k, 0)
}
