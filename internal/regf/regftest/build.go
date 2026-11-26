// Package regftest builds small regf hives for tests (fixtures).
package regftest

import (
	"encoding/binary"
	"time"
	"unicode/utf16"
)

// Node is a key to write.
type Node struct {
	Name      string
	LastWrite time.Time
	Values    []Val
	Children  []*Node
}

// Val is a value to write.
type Val struct {
	Name string
	Type uint32
	Data []byte
}

// SZ encodes a REG_SZ value.
func SZ(name, s string) Val { return Val{name, 1, UTF16Z(s)} }

// DWORD encodes a REG_DWORD value.
func DWORD(name string, n uint32) Val {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, n)
	return Val{name, 4, b}
}

// QWORD encodes a REG_QWORD value.
func QWORD(name string, n uint64) Val {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, n)
	return Val{name, 11, b}
}

// UTF16Z encodes a NUL-terminated UTF-16LE string.
func UTF16Z(s string) []byte {
	u := append(utf16.Encode([]rune(s)), 0)
	b := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return b
}

type builder struct{ data []byte }

var le = binary.LittleEndian

func (b *builder) alloc(payload []byte) uint32 {
	size := (len(payload) + 4 + 7) &^ 7
	off := uint32(len(b.data))
	cell := make([]byte, size)
	le.PutUint32(cell, uint32(-int32(size)))
	copy(cell[4:], payload)
	b.data = append(b.data, cell...)
	return off
}

func ft(t time.Time) uint64 {
	if t.IsZero() {
		return 0
	}
	return uint64(t.UnixNano()/100) + 116444736000000000
}

func ascii(s string) bool {
	for _, r := range s {
		if r > 0x7f {
			return false
		}
	}
	return true
}

func (b *builder) value(v Val) uint32 {
	name := []byte(v.Name)
	flags := uint16(1)
	if !ascii(v.Name) {
		name = UTF16Z(v.Name)
		name = name[:len(name)-2]
		flags = 0
	}
	p := make([]byte, 20+len(name))
	copy(p, "vk")
	le.PutUint16(p[2:], uint16(len(name)))
	le.PutUint32(p[12:], v.Type)
	le.PutUint16(p[16:], flags)
	copy(p[20:], name)
	switch {
	case len(v.Data) <= 4:
		var d [4]byte
		copy(d[:], v.Data)
		le.PutUint32(p[4:], uint32(len(v.Data))|0x80000000)
		le.PutUint32(p[8:], le.Uint32(d[:]))
	case len(v.Data) > 16344:
		var segs []uint32
		for i := 0; i < len(v.Data); i += 16344 {
			end := i + 16344
			if end > len(v.Data) {
				end = len(v.Data)
			}
			segs = append(segs, b.alloc(v.Data[i:end]))
		}
		list := make([]byte, 4*len(segs))
		for i, s := range segs {
			le.PutUint32(list[4*i:], s)
		}
		lo := b.alloc(list)
		db := make([]byte, 8)
		copy(db, "db")
		le.PutUint16(db[2:], uint16(len(segs)))
		le.PutUint32(db[4:], lo)
		le.PutUint32(p[4:], uint32(len(v.Data)))
		le.PutUint32(p[8:], b.alloc(db))
	default:
		le.PutUint32(p[4:], uint32(len(v.Data)))
		le.PutUint32(p[8:], b.alloc(v.Data))
	}
	return b.alloc(p)
}

func (b *builder) node(n *Node, root bool) uint32 {
	var kids []uint32
	for _, c := range n.Children {
		kids = append(kids, b.node(c, false))
	}
	subList := uint32(0xFFFFFFFF)
	if len(kids) > 0 {
		l := make([]byte, 4+8*len(kids))
		copy(l, "lf")
		le.PutUint16(l[2:], uint16(len(kids)))
		for i, k := range kids {
			le.PutUint32(l[4+8*i:], k)
		}
		subList = b.alloc(l)
	}
	valList := uint32(0xFFFFFFFF)
	if len(n.Values) > 0 {
		var vs []uint32
		for _, v := range n.Values {
			vs = append(vs, b.value(v))
		}
		l := make([]byte, 4*len(vs))
		for i, v := range vs {
			le.PutUint32(l[4*i:], v)
		}
		valList = b.alloc(l)
	}
	name := []byte(n.Name)
	flags := uint16(0x20)
	if !ascii(n.Name) {
		name = UTF16Z(n.Name)
		name = name[:len(name)-2]
		flags = 0
	}
	if root {
		flags |= 0x04 | 0x08
	}
	p := make([]byte, 76+len(name))
	copy(p, "nk")
	le.PutUint16(p[2:], flags)
	le.PutUint64(p[4:], ft(n.LastWrite))
	le.PutUint32(p[20:], uint32(len(kids)))
	le.PutUint32(p[28:], subList)
	le.PutUint32(p[32:], 0xFFFFFFFF)
	le.PutUint32(p[36:], uint32(len(n.Values)))
	le.PutUint32(p[40:], valList)
	le.PutUint32(p[44:], 0xFFFFFFFF)
	le.PutUint32(p[48:], 0xFFFFFFFF)
	le.PutUint16(p[72:], uint16(len(name)))
	copy(p[76:], name)
	return b.alloc(p)
}

// Build serialises a hive whose root key is root.
func Build(root *Node) []byte {
	b := &builder{data: make([]byte, 32)} // hbin header
	rootOff := b.node(root, true)
	size := (len(b.data) + 4095) &^ 4095
	if pad := size - len(b.data); pad > 0 {
		free := make([]byte, pad)
		if pad >= 4 {
			le.PutUint32(free, uint32(pad))
		}
		b.data = append(b.data, free...)
	}
	copy(b.data, "hbin")
	le.PutUint32(b.data[8:], uint32(size))
	base := make([]byte, 4096)
	copy(base, "regf")
	le.PutUint32(base[4:], 1)
	le.PutUint32(base[8:], 1)
	le.PutUint64(base[12:], ft(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)))
	le.PutUint32(base[20:], 1)
	le.PutUint32(base[24:], 5)
	le.PutUint32(base[32:], 1)
	le.PutUint32(base[36:], rootOff)
	le.PutUint32(base[40:], uint32(size))
	return append(base, b.data...)
}
