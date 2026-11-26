package prefetch

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"testing"
)

// encodeLiterals is a minimal Xpress Huffman encoder emitting only literals
// with 8-bit codes (symbol i → code i). It mirrors the MS-XCA bit layout.
func encodeLiterals(data []byte) []byte {
	var out []byte
	for start := 0; start < len(data) || start == 0; start += 65536 {
		end := start + 65536
		if end > len(data) {
			end = len(data)
		}
		blk := data[start:end]
		table := make([]byte, 256)
		for i := 0; i < 128; i++ {
			table[i] = 0x88
		}
		out = append(out, table...)
		bits := len(blk) * 8
		words := 2
		if bits > 16 {
			words = 2 + (bits-17)/16 + 1
		}
		padded := make([]byte, words*2)
		copy(padded, blk)
		for w := 0; w < words; w++ {
			out = binary.LittleEndian.AppendUint16(out, uint16(padded[2*w])<<8|uint16(padded[2*w+1]))
		}
		if end == len(data) {
			break
		}
	}
	return out
}

func TestXpressLiterals(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for _, n := range []int{1, 2, 3, 17, 1000, 65536, 65537, 200000} {
		data := make([]byte, n)
		r.Read(data)
		got, err := DecompressXpressHuffman(encodeLiterals(data), n)
		if err != nil {
			t.Fatalf("n=%d: %v", n, err)
		}
		if !bytes.Equal(got, data) {
			t.Fatalf("n=%d: mismatch", n)
		}
	}
}

// A hand-built stream with a match: literals 'a','b' then match len 4 offset 2 → "ababab".
func TestXpressMatch(t *testing.T) {
	// Codes: give 'a'(97), 'b'(98) and symbol 256+16*1+1 (= len 1+3=4, offBits 1) length 2 each... use a full code:
	// 4 symbols of length 2, canonical order: 97→00, 98→01, 256→10, 273→11.
	lens := make([]byte, 256)
	set := func(sym int, l byte) {
		if sym%2 == 0 {
			lens[sym/2] |= l
		} else {
			lens[sym/2] |= l << 4
		}
	}
	set(97, 2)
	set(98, 2)
	set(256, 2)
	set(273, 2) // 273-256 = 17 → length nibble 1, offBits 1
	// Bitstream: 00 (a) 01 (b) 11 (match) + 1 offset bit '0' → offset = 0 + 2 = 2, length 1+3 = 4.
	// bits: 0001110 then zero padding.
	var w uint16 = 0b0001110 << 9
	in := append(lens, byte(w), byte(w>>8), 0, 0, 0, 0)
	got, err := DecompressXpressHuffman(in, 6)
	if err != nil || string(got) != "ababab" {
		t.Fatalf("%v %q", err, got)
	}
}
