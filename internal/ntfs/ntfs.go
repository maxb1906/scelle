// Package ntfs reads files directly from an NTFS volume (\\.\C:) through
// the MFT, to copy files locked by the system (Amcache.hve, loaded hives)
// without going through the file system driver. Read-only: the volume is
// only ever read.
package ntfs

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode/utf16"
)

var le = binary.LittleEndian

// Attribute types.
const (
	attrStandardInfo  = 0x10
	attrAttributeList = 0x20
	attrFileName      = 0x30
	attrData          = 0x80
	attrIndexRoot     = 0x90
	attrIndexAlloc    = 0xA0
	attrEnd           = 0xFFFFFFFF

	rootRecord = 5
)

var (
	ErrNotNTFS     = errors.New("ntfs: not an NTFS volume")
	ErrNotFound    = errors.New("ntfs: file not found")
	ErrUnsupported = errors.New("ntfs: compressed or encrypted data not supported")
	ErrTooLarge    = errors.New("ntfs: file larger than allowed")
)

// Volume is an opened NTFS volume.
type Volume struct {
	r          io.ReaderAt
	cluster    int64
	recordSize int64
	indexSize  int64
	mftRuns    []run
	sectorSize int64
}

type run struct {
	vcn, lcn, length int64 // lcn < 0 = sparse
}

// Open reads the boot sector and the $MFT data runs.
func Open(r io.ReaderAt) (*Volume, error) {
	bs := make([]byte, 512)
	if _, err := r.ReadAt(bs, 0); err != nil {
		return nil, err
	}
	if string(bs[3:11]) != "NTFS    " {
		return nil, ErrNotNTFS
	}
	bps := int64(le.Uint16(bs[0x0B:]))
	spc := int64(bs[0x0D])
	if bps == 0 || spc == 0 {
		return nil, ErrNotNTFS
	}
	if spc > 0x80 { // 2^(256-n) sectors for large clusters
		spc = 1 << (256 - spc)
	}
	v := &Volume{r: r, cluster: bps * spc, sectorSize: bps}
	clRec := int8(bs[0x40])
	if clRec < 0 {
		v.recordSize = 1 << uint(-clRec)
	} else {
		v.recordSize = int64(clRec) * v.cluster
	}
	clIdx := int8(bs[0x44])
	if clIdx < 0 {
		v.indexSize = 1 << uint(-clIdx)
	} else {
		v.indexSize = int64(clIdx) * v.cluster
	}
	if v.recordSize < 512 || v.recordSize > 65536 {
		return nil, ErrNotNTFS
	}
	mftLCN := int64(le.Uint64(bs[0x30:]))
	rec := make([]byte, v.recordSize)
	if _, err := r.ReadAt(rec, mftLCN*v.cluster); err != nil {
		return nil, err
	}
	if err := v.fixup(rec, "FILE"); err != nil {
		return nil, fmt.Errorf("$MFT record: %w", err)
	}
	v.mftRuns = []run{{0, mftLCN, (v.recordSize + v.cluster - 1) / v.cluster}}
	attrs, err := parseAttrs(rec)
	if err != nil {
		return nil, err
	}
	var runs []run
	for _, a := range attrs {
		if a.typ == attrData && a.name == "" && a.nonResident {
			runs = append(runs, a.runs...)
		}
	}
	if len(runs) == 0 {
		return nil, errors.New("ntfs: $MFT has no data runs")
	}
	v.mftRuns = runs
	// A heavily fragmented $MFT keeps more runs in extension records.
	for _, a := range attrs {
		if a.typ == attrAttributeList {
			if more, err := v.listedRuns(0, a, attrData, ""); err == nil && len(more) > len(runs) {
				v.mftRuns = more
			}
		}
	}
	return v, nil
}

// fixup applies the update sequence array of a multi-sector record.
func (v *Volume) fixup(b []byte, sig string) error {
	if len(b) < 8 || string(b[:4]) != sig {
		return fmt.Errorf("ntfs: bad %s signature", sig)
	}
	usaOff := int(le.Uint16(b[4:]))
	usaCnt := int(le.Uint16(b[6:]))
	if usaCnt == 0 || usaOff+usaCnt*2 > len(b) {
		return errors.New("ntfs: bad update sequence")
	}
	usn := le.Uint16(b[usaOff:])
	sector := int(v.sectorSize)
	if sector == 0 || (usaCnt-1)*sector > len(b) {
		sector = 512
	}
	for i := 1; i < usaCnt; i++ {
		end := i*sector - 2
		if end+2 > len(b) {
			break
		}
		if le.Uint16(b[end:]) != usn {
			return errors.New("ntfs: torn record (update sequence mismatch)")
		}
		copy(b[end:end+2], b[usaOff+2*i:usaOff+2*i+2])
	}
	return nil
}

type attr struct {
	typ         uint32
	name        string
	nonResident bool
	flags       uint16
	id          uint16
	value       []byte // resident
	runs        []run  // non-resident
	startVCN    int64
	realSize    int64
	initSize    int64
}

func utf16le(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = le.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

func parseAttrs(rec []byte) ([]attr, error) {
	off := int(le.Uint16(rec[20:]))
	var out []attr
	for off+16 <= len(rec) {
		typ := le.Uint32(rec[off:])
		if typ == attrEnd {
			break
		}
		l := int(le.Uint32(rec[off+4:]))
		if l < 16 || off+l > len(rec) {
			return out, errors.New("ntfs: bad attribute length")
		}
		a := rec[off : off+l]
		at := attr{typ: typ, nonResident: a[8] != 0, flags: le.Uint16(a[12:]), id: le.Uint16(a[14:])}
		if nl := int(a[9]); nl > 0 {
			no := int(le.Uint16(a[10:]))
			if no+2*nl <= len(a) {
				at.name = utf16le(a[no : no+2*nl])
			}
		}
		if !at.nonResident {
			if len(a) < 24 {
				return out, errors.New("ntfs: short resident attribute")
			}
			vl := int(le.Uint32(a[16:]))
			vo := int(le.Uint16(a[20:]))
			if vo+vl > len(a) {
				return out, errors.New("ntfs: bad resident value")
			}
			at.value = a[vo : vo+vl]
		} else {
			if len(a) < 64 {
				return out, errors.New("ntfs: short non-resident attribute")
			}
			at.startVCN = int64(le.Uint64(a[16:]))
			ro := int(le.Uint16(a[32:]))
			at.realSize = int64(le.Uint64(a[48:]))
			at.initSize = int64(le.Uint64(a[56:]))
			if ro > len(a) {
				return out, errors.New("ntfs: bad runlist offset")
			}
			runs, err := decodeRuns(a[ro:], at.startVCN)
			if err != nil {
				return out, err
			}
			at.runs = runs
		}
		out = append(out, at)
		off += l
	}
	return out, nil
}

func decodeRuns(b []byte, vcn int64) ([]run, error) {
	var out []run
	lcn := int64(0)
	for i := 0; i < len(b); {
		h := b[i]
		if h == 0 {
			break
		}
		ln, lo := int(h&0x0F), int(h>>4)
		if ln == 0 || ln > 8 || lo > 8 || i+1+ln+lo > len(b) {
			return nil, errors.New("ntfs: bad data run")
		}
		var length int64
		for j := ln - 1; j >= 0; j-- {
			length = length<<8 | int64(b[i+1+j])
		}
		r := run{vcn: vcn, length: length, lcn: -1}
		if lo > 0 {
			var delta int64
			for j := lo - 1; j >= 0; j-- {
				delta = delta<<8 | int64(b[i+1+ln+j])
			}
			if b[i+ln+lo]&0x80 != 0 { // sign-extend
				delta -= 1 << (8 * uint(lo))
			}
			lcn += delta
			r.lcn = lcn
		}
		out = append(out, r)
		vcn += length
		i += 1 + ln + lo
	}
	return out, nil
}

// readRuns reads [off, off+n) of a non-resident stream.
func (v *Volume) readRuns(runs []run, off int64, p []byte) error {
	for len(p) > 0 {
		vcn := off / v.cluster
		var cur *run
		for i := range runs {
			if vcn >= runs[i].vcn && vcn < runs[i].vcn+runs[i].length {
				cur = &runs[i]
				break
			}
		}
		if cur == nil {
			return fmt.Errorf("ntfs: VCN %d not mapped", vcn)
		}
		inRun := (cur.vcn+cur.length)*v.cluster - off
		n := int64(len(p))
		if n > inRun {
			n = inRun
		}
		if cur.lcn < 0 {
			for i := int64(0); i < n; i++ {
				p[i] = 0
			}
		} else {
			pos := cur.lcn*v.cluster + (off - cur.vcn*v.cluster)
			if _, err := v.r.ReadAt(p[:n], pos); err != nil {
				return err
			}
		}
		p = p[n:]
		off += n
	}
	return nil
}

// record reads and fixes up MFT record n.
func (v *Volume) record(n int64) ([]byte, error) {
	b := make([]byte, v.recordSize)
	if err := v.readRuns(v.mftRuns, n*v.recordSize, b); err != nil {
		return nil, err
	}
	if err := v.fixup(b, "FILE"); err != nil {
		return nil, fmt.Errorf("record %d: %w", n, err)
	}
	if le.Uint16(b[22:])&1 == 0 {
		return nil, fmt.Errorf("record %d: not in use", n)
	}
	return b, nil
}

// listedRuns gathers the runs of an attribute spread over extension records.
func (v *Volume) listedRuns(base int64, list attr, typ uint32, name string) ([]run, error) {
	data := list.value
	if list.nonResident {
		data = make([]byte, list.realSize)
		if err := v.readRuns(list.runs, 0, data); err != nil {
			return nil, err
		}
	}
	type piece struct {
		vcn int64
		ref int64
	}
	var pieces []piece
	for off := 0; off+26 <= len(data); {
		l := int(le.Uint16(data[off+4:]))
		if l < 26 || off+l > len(data) {
			break
		}
		t := le.Uint32(data[off:])
		nl, no := int(data[off+6]), int(data[off+7])
		nm := ""
		if nl > 0 && off+no+2*nl <= len(data) {
			nm = utf16le(data[off+no : off+no+2*nl])
		}
		if t == typ && nm == name {
			pieces = append(pieces, piece{int64(le.Uint64(data[off+8:])), int64(le.Uint64(data[off+16:]) & 0xFFFFFFFFFFFF)})
		}
		off += l
	}
	sort.Slice(pieces, func(i, j int) bool { return pieces[i].vcn < pieces[j].vcn })
	var runs []run
	seen := map[int64]bool{}
	for _, p := range pieces {
		if seen[p.ref] {
			continue
		}
		seen[p.ref] = true
		rec, err := v.record(p.ref)
		if err != nil {
			return nil, err
		}
		attrs, err := parseAttrs(rec)
		if err != nil {
			return nil, err
		}
		for _, a := range attrs {
			if a.typ == typ && a.name == name && a.nonResident {
				runs = append(runs, a.runs...)
			}
		}
	}
	sort.Slice(runs, func(i, j int) bool { return runs[i].vcn < runs[j].vcn })
	return runs, nil
}

// stream returns the attribute (type, name) of record n, merging extension records.
func (v *Volume) stream(n int64, typ uint32, name string) (*attr, error) {
	rec, err := v.record(n)
	if err != nil {
		return nil, err
	}
	attrs, err := parseAttrs(rec)
	if err != nil {
		return nil, err
	}
	var found *attr
	var list *attr
	for i := range attrs {
		a := &attrs[i]
		if a.typ == attrAttributeList {
			list = a
		}
		if a.typ == typ && a.name == name && (found == nil || a.startVCN < found.startVCN) {
			found = a
		}
	}
	if list != nil && (found == nil || found.nonResident) {
		runs, err := v.listedRuns(n, *list, typ, name)
		if err == nil && len(runs) > 0 {
			if found == nil {
				// The first extent (with sizes) lives in an extension record.
				first, err := v.firstExtent(*list, typ, name)
				if err != nil {
					return nil, err
				}
				found = first
			}
			found.runs = runs
		}
	}
	if found == nil {
		return nil, ErrNotFound
	}
	return found, nil
}

func (v *Volume) firstExtent(list attr, typ uint32, name string) (*attr, error) {
	data := list.value
	if list.nonResident {
		data = make([]byte, list.realSize)
		if err := v.readRuns(list.runs, 0, data); err != nil {
			return nil, err
		}
	}
	for off := 0; off+26 <= len(data); {
		l := int(le.Uint16(data[off+4:]))
		if l < 26 || off+l > len(data) {
			break
		}
		if le.Uint32(data[off:]) == typ && le.Uint64(data[off+8:]) == 0 {
			ref := int64(le.Uint64(data[off+16:]) & 0xFFFFFFFFFFFF)
			rec, err := v.record(ref)
			if err != nil {
				return nil, err
			}
			attrs, _ := parseAttrs(rec)
			for i := range attrs {
				if attrs[i].typ == typ && attrs[i].name == name && attrs[i].startVCN == 0 {
					return &attrs[i], nil
				}
			}
		}
		off += l
	}
	return nil, ErrNotFound
}

// readAttr returns the full content of an attribute.
func (v *Volume) readAttr(a *attr, max int64) ([]byte, error) {
	if !a.nonResident {
		return append([]byte(nil), a.value...), nil
	}
	if a.flags&0x0001 != 0 || a.flags&0x4000 != 0 {
		return nil, ErrUnsupported
	}
	if max > 0 && a.realSize > max {
		return nil, ErrTooLarge
	}
	b := make([]byte, a.realSize)
	init := a.initSize
	if init > a.realSize || init <= 0 {
		init = a.realSize
	}
	if err := v.readRuns(a.runs, 0, b[:init]); err != nil {
		return nil, err
	}
	return b, nil
}

type dirEntry struct {
	ref  int64
	name string
	ns   byte
}

func indexEntries(b []byte) []dirEntry {
	var out []dirEntry
	for off := 0; off+16 <= len(b); {
		l := int(le.Uint16(b[off+8:]))
		cl := int(le.Uint16(b[off+10:]))
		flags := le.Uint32(b[off+12:])
		if l < 16 || off+l > len(b) {
			break
		}
		if flags&2 != 0 { // last entry
			break
		}
		if cl >= 66 && off+16+cl <= len(b) {
			fn := b[off+16 : off+16+cl]
			nl := int(fn[64])
			if 66+2*nl <= len(fn) {
				out = append(out, dirEntry{ref: int64(le.Uint64(b[off:]) & 0xFFFFFFFFFFFF), name: utf16le(fn[66 : 66+2*nl]), ns: fn[65]})
			}
		}
		off += l
	}
	return out
}

// list returns the entries of directory record n.
func (v *Volume) list(n int64) ([]dirEntry, error) {
	root, err := v.stream(n, attrIndexRoot, "$I30")
	if err != nil {
		return nil, fmt.Errorf("not a directory: %w", err)
	}
	if len(root.value) < 32 {
		return nil, errors.New("ntfs: short index root")
	}
	hdr := root.value[16:]
	eo := int(le.Uint32(hdr))
	ts := int(le.Uint32(hdr[4:]))
	var out []dirEntry
	if eo < ts && ts <= len(hdr) {
		out = append(out, indexEntries(hdr[eo:ts])...)
	}
	alloc, err := v.stream(n, attrIndexAlloc, "$I30")
	if err != nil {
		return out, nil
	}
	data, err := v.readAttr(alloc, 256<<20)
	if err != nil {
		return out, err
	}
	bs := v.indexSize
	if bs <= 0 {
		bs = 4096
	}
	for off := int64(0); off+bs <= int64(len(data)); off += bs {
		blk := data[off : off+bs]
		if string(blk[:4]) != "INDX" || v.fixup(blk, "INDX") != nil {
			continue
		}
		h := blk[24:]
		eo, ts := int(le.Uint32(h)), int(le.Uint32(h[4:]))
		if eo < ts && ts <= len(h) {
			out = append(out, indexEntries(h[eo:ts])...)
		}
	}
	return out, nil
}

// Lookup resolves a path relative to the volume root (e.g. `Windows\appcompat\Programs\Amcache.hve`).
func (v *Volume) Lookup(path string) (int64, error) {
	cur := int64(rootRecord)
	for _, part := range strings.Split(strings.Trim(strings.ReplaceAll(path, "/", `\`), `\`), `\`) {
		if part == "" {
			continue
		}
		ents, err := v.list(cur)
		if err != nil {
			return 0, err
		}
		next := int64(-1)
		for _, e := range ents {
			if e.ns != 2 && strings.EqualFold(e.name, part) {
				next = e.ref
				break
			}
		}
		if next < 0 {
			for _, e := range ents { // 8.3 short name fallback
				if strings.EqualFold(e.name, part) {
					next = e.ref
					break
				}
			}
		}
		if next < 0 {
			return 0, fmt.Errorf("%w: %s", ErrNotFound, path)
		}
		cur = next
	}
	return cur, nil
}

// ReadFile returns the unnamed $DATA stream of path (max bytes, 0 = no limit).
func (v *Volume) ReadFile(path string, max int64) ([]byte, error) {
	n, err := v.Lookup(path)
	if err != nil {
		return nil, err
	}
	a, err := v.stream(n, attrData, "")
	if err != nil {
		return nil, err
	}
	return v.readAttr(a, max)
}

// ReadDir lists the names of a directory (Win32 / POSIX names).
func (v *Volume) ReadDir(path string) ([]string, error) {
	n, err := v.Lookup(path)
	if err != nil {
		return nil, err
	}
	ents, err := v.list(n)
	if err != nil {
		return nil, err
	}
	seen := map[int64]bool{}
	var out []string
	for _, e := range ents {
		if e.ns == 2 || seen[e.ref] {
			continue
		}
		seen[e.ref] = true
		out = append(out, e.name)
	}
	sort.Strings(out)
	return out, nil
}
