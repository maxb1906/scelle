package prefetch

import (
	"encoding/binary"
	"errors"
	"sort"
)

var errCorrupt = errors.New("xpress: corrupt input")

// DecompressXpressHuffman implements the MS-XCA "LZ77 + Huffman" algorithm
// (section 2.2.4), used by Windows 10+ for Prefetch files (MAM\x04).
func DecompressXpressHuffman(in []byte, outSize int) ([]byte, error) {
	out := make([]byte, 0, outSize)
	pos := 0
	read16 := func() (uint32, error) {
		if pos+2 > len(in) {
			return 0, errCorrupt
		}
		v := uint32(binary.LittleEndian.Uint16(in[pos:]))
		pos += 2
		return v, nil
	}
	for len(out) < outSize {
		if pos+256 > len(in) {
			return nil, errCorrupt
		}
		var lens [512]uint8
		for i := 0; i < 256; i++ {
			lens[2*i] = in[pos+i] & 0x0F
			lens[2*i+1] = in[pos+i] >> 4
		}
		pos += 256
		table, err := buildTable(lens[:])
		if err != nil {
			return nil, err
		}
		a, err := read16()
		if err != nil {
			return nil, err
		}
		b, err := read16()
		if err != nil {
			return nil, err
		}
		next := a<<16 | b
		extra := 16
		consume := func(n int) error {
			next <<= uint(n)
			extra -= n
			if extra < 0 {
				w, err := read16()
				if err != nil {
					// Tolerate the end of the stream: missing words are zero.
					if len(out) >= outSize {
						return nil
					}
					w = 0
					pos = len(in)
				}
				next |= w << uint(-extra)
				extra += 16
			}
			return nil
		}
		blockEnd := len(out) + 65536
		if blockEnd > outSize {
			blockEnd = outSize
		}
		for len(out) < blockEnd {
			e := table[next>>17]
			if e.len == 0 {
				return nil, errCorrupt
			}
			sym := int(e.sym)
			if err := consume(int(e.len)); err != nil {
				return nil, err
			}
			if sym < 256 {
				out = append(out, byte(sym))
				continue
			}
			if sym == 256 && pos >= len(in) {
				break
			}
			sym -= 256
			length := sym & 15
			offBits := sym >> 4
			if length == 15 {
				if pos >= len(in) {
					return nil, errCorrupt
				}
				length = int(in[pos])
				pos++
				if length == 255 {
					if pos+2 > len(in) {
						return nil, errCorrupt
					}
					length = int(binary.LittleEndian.Uint16(in[pos:]))
					pos += 2
					if length == 0 {
						if pos+4 > len(in) {
							return nil, errCorrupt
						}
						length = int(binary.LittleEndian.Uint32(in[pos:]))
						pos += 4
					}
					if length < 15 {
						return nil, errCorrupt
					}
					length -= 15
				}
				length += 15
			}
			length += 3
			off := 0
			if offBits > 0 {
				off = int(next >> uint(32-offBits))
			}
			off += 1 << uint(offBits)
			if err := consume(offBits); err != nil {
				return nil, err
			}
			if off > len(out) {
				return nil, errCorrupt
			}
			for i := 0; i < length && len(out) < outSize; i++ {
				out = append(out, out[len(out)-off])
			}
		}
	}
	return out, nil
}

type tableEntry struct {
	sym uint16
	len uint8
}

// buildTable builds a 2^15 direct lookup table for canonical codes.
func buildTable(lens []uint8) ([]tableEntry, error) {
	type sl struct {
		sym int
		l   uint8
	}
	var syms []sl
	for s, l := range lens {
		if l > 0 {
			syms = append(syms, sl{s, l})
		}
	}
	if len(syms) == 0 {
		return nil, errCorrupt
	}
	sort.Slice(syms, func(i, j int) bool {
		if syms[i].l != syms[j].l {
			return syms[i].l < syms[j].l
		}
		return syms[i].sym < syms[j].sym
	})
	table := make([]tableEntry, 1<<15)
	code := 0
	cur := syms[0].l
	for _, s := range syms {
		code <<= uint(s.l - cur)
		cur = s.l
		start := code << uint(15-s.l)
		n := 1 << uint(15-s.l)
		if start+n > len(table) {
			return nil, errCorrupt
		}
		for i := 0; i < n; i++ {
			table[start+i] = tableEntry{uint16(s.sym), s.l}
		}
		code++
	}
	return table, nil
}
