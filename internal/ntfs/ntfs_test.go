package ntfs

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"testing"
)

// testdata/volume.raw.gz was made with mkntfs + ntfscp (see docs/dev.md).
func volume(t *testing.T) *Volume {
	t.Helper()
	f, err := os.Open("testdata/volume.raw.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, _ := gzip.NewReader(f)
	b, _ := io.ReadAll(z)
	// Wrap with a 4096-aligned reader, as on a real volume handle.
	v, err := Open(SectorReader{R: bytes.NewReader(b), Block: 4096})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func TestReadFiles(t *testing.T) {
	v := volume(t)
	cases := map[string]string{
		"small.txt":  "96cd0aa5f0de71f312b6791ac3bd7c9dbce016b36d4c7122d8b96e8c480d88da",
		"MEDIUM.BIN": "8e3203090dee86bf7d6899f70c3a157f33da334b8b99b57085b60efe589142ae",
		`\Big.Bin`:   "c2fdd92b0cec701af8261146b905753751bc5ba9f4b23f7c40884c7dd010add6",
	}
	for p, want := range cases {
		b, err := v.ReadFile(p, 0)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if got := sum(b); got != want {
			t.Errorf("%s: sha256 %s, want %s (len %d)", p, got, want, len(b))
		}
	}
	if b, err := v.ReadFile("filler_with_a_long_name_77.txt", 0); err != nil || string(b) != "file 77\n" {
		t.Fatalf("filler: %v %q", err, b)
	}
	if _, err := v.ReadFile("missing.txt", 0); err == nil {
		t.Fatal("missing file found")
	}
	if _, err := v.ReadFile("Big.Bin", 1024); err != ErrTooLarge {
		t.Fatalf("max not enforced: %v", err)
	}
	names, err := v.ReadDir(`\`)
	if err != nil || len(names) < 83 {
		t.Fatalf("readdir: %v %d", err, len(names))
	}
	if _, err := v.Lookup(`$Extend\$ObjId`); err != nil {
		t.Fatalf("subdirectory lookup: %v", err)
	}
}

func TestNotNTFS(t *testing.T) {
	if _, err := Open(bytes.NewReader(make([]byte, 4096))); err != ErrNotNTFS {
		t.Fatal(err)
	}
}
