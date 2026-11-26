// Package fileinfo hashes and verifies binaries of the analysed machine with a
// per-path cache, so that ntdll.dll is hashed once and not 200 times.
package fileinfo

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/maxb1906/scelle/internal/heuristics"
	"github.com/maxb1906/scelle/internal/seal"
)

// Signature statuses.
const (
	SigValid    = "valide"
	SigUnsigned = "non_signe"
	SigInvalid  = "invalide"
	SigUnknown  = "inconnu"
)

// SigInfo is the Authenticode / catalog verification outcome.
type SigInfo struct {
	Status  string `json:"status"`
	Signer  string `json:"signer,omitempty"`
	Catalog bool   `json:"catalog,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

// Heuristic converts to the heuristics enum.
func (s *SigInfo) Heuristic() heuristics.Signature {
	if s == nil {
		return heuristics.SigUnknown
	}
	switch s.Status {
	case SigValid:
		return heuristics.SigValid
	case SigUnsigned:
		return heuristics.SigUnsigned
	case SigInvalid:
		return heuristics.SigInvalid
	}
	return heuristics.SigUnknown
}

// Info describes a file on disk.
type Info struct {
	Path      string   `json:"path"`
	Exists    bool     `json:"exists"`
	SHA256    string   `json:"sha256,omitempty"`
	Size      int64    `json:"size,omitempty"`
	ModTime   string   `json:"mtime,omitempty"`
	Error     string   `json:"error,omitempty"`
	Signature *SigInfo `json:"signature,omitempty"`
}

// MaxHashSize skips very large files (hash would dominate collection time).
const MaxHashSize = 512 << 20

type entry struct {
	once sync.Once
	info Info
	sig  sync.Once
}

var (
	mu    sync.Mutex
	cache = map[string]*entry{}
)

func get(path string) *entry {
	k := strings.ToLower(path)
	mu.Lock()
	defer mu.Unlock()
	e, ok := cache[k]
	if !ok {
		e = &entry{}
		cache[k] = e
	}
	return e
}

// Hash returns the (cached) SHA-256 of path.
func Hash(path string) Info {
	if path == "" {
		return Info{}
	}
	e := get(path)
	e.once.Do(func() {
		e.info = hashFile(path)
	})
	return e.info
}

func hashFile(path string) Info {
	inf := Info{Path: path}
	f, err := seal.OpenReadOnly(path)
	if err != nil {
		inf.Error = err.Error()
		inf.Exists = !errors.Is(err, fs.ErrNotExist)
		return inf
	}
	defer f.Close()
	inf.Exists = true
	if st, err := f.Stat(); err == nil {
		inf.Size = st.Size()
		inf.ModTime = st.ModTime().UTC().Format(time.RFC3339Nano)
		if st.Size() > MaxHashSize {
			inf.Error = "file too large, not hashed"
			return inf
		}
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		inf.Error = err.Error()
		return inf
	}
	inf.SHA256 = hex.EncodeToString(h.Sum(nil))
	return inf
}

// HashAndVerify returns hash and signature (both cached).
func HashAndVerify(path string) Info {
	inf := Hash(path)
	if !inf.Exists {
		return inf
	}
	e := get(path)
	e.sig.Do(func() {
		s := verify(path)
		mu.Lock()
		e.info.Signature = &s
		mu.Unlock()
	})
	mu.Lock()
	defer mu.Unlock()
	return e.info
}

// All returns every cached file, sorted by path.
func All() []Info {
	mu.Lock()
	defer mu.Unlock()
	out := make([]Info, 0, len(cache))
	for _, e := range cache {
		if e.info.Path != "" {
			out = append(out, e.info)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// Reset clears the cache (called at the start of every collection).
func Reset() {
	mu.Lock()
	cache = map[string]*entry{}
	mu.Unlock()
}
