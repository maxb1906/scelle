package seal

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
)

// GenesisHash is the "previous hash" of the first journal line.
var GenesisHash = strings.Repeat("0", 64)

// Journal results.
const (
	ResultOK      = "ok"
	ResultError   = "error"
	ResultSkipped = "skipped"
	ResultTimeout = "timeout"
	ResultInfo    = "info"
)

// JournalEntry is one action of the chain of custody.
type JournalEntry struct {
	Seq        int    `json:"seq"`
	Time       string `json:"ts"`
	Collector  string `json:"collector"`
	Action     string `json:"action"`
	Result     string `json:"result"`
	Artifact   string `json:"artifact,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
	Size       int64  `json:"size,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
	Message    string `json:"message,omitempty"`
	Prev       string `json:"prev"`
}

// journalLine is the on-disk form: the hash covers the exact bytes of entry.
type journalLine struct {
	Entry json.RawMessage `json:"entry"`
	Hash  string          `json:"hash"`
}

// Journal is an append-only, hash-chained action log.
type Journal struct {
	mu    sync.Mutex
	now   func() time.Time
	lines [][]byte
	last  string
	seq   int
	tap   func(JournalEntry)
}

func NewJournal(now func() time.Time) *Journal {
	if now == nil {
		now = time.Now
	}
	return &Journal{now: now, last: GenesisHash}
}

// SetTap registers a callback invoked for each appended entry (progress display).
func (j *Journal) SetTap(f func(JournalEntry)) { j.mu.Lock(); j.tap = f; j.mu.Unlock() }

// Append adds an entry, filling Seq, Time and Prev.
func (j *Journal) Append(e JournalEntry) JournalEntry {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.seq++
	e.Seq = j.seq
	if e.Time == "" {
		e.Time = j.now().UTC().Format(time.RFC3339Nano)
	}
	e.Prev = j.last
	raw, _ := json.Marshal(e)
	sum := sha256.Sum256(raw)
	h := hex.EncodeToString(sum[:])
	line, _ := json.Marshal(journalLine{Entry: raw, Hash: h})
	j.lines = append(j.lines, line)
	j.last = h
	if j.tap != nil {
		j.tap(e)
	}
	return e
}

// LastHash returns the head of the chain.
func (j *Journal) LastHash() string { j.mu.Lock(); defer j.mu.Unlock(); return j.last }

// Len returns the number of entries.
func (j *Journal) Len() int { j.mu.Lock(); defer j.mu.Unlock(); return len(j.lines) }

// Bytes renders the journal as JSON Lines.
func (j *Journal) Bytes() []byte {
	j.mu.Lock()
	defer j.mu.Unlock()
	var b bytes.Buffer
	for _, l := range j.lines {
		b.Write(l)
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// VerifyJournal checks the chain and returns the parsed entries and head hash.
func VerifyJournal(r io.Reader) ([]JournalEntry, string, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	prev := GenesisHash
	var out []JournalEntry
	n := 0
	for sc.Scan() {
		n++
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var l journalLine
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			return out, prev, fmt.Errorf("line %d: %w", n, err)
		}
		sum := sha256.Sum256(l.Entry)
		if hex.EncodeToString(sum[:]) != l.Hash {
			return out, prev, fmt.Errorf("line %d: hash mismatch (entry altered)", n)
		}
		var e JournalEntry
		if err := json.Unmarshal(l.Entry, &e); err != nil {
			return out, prev, fmt.Errorf("line %d: %w", n, err)
		}
		if e.Prev != prev {
			return out, prev, fmt.Errorf("line %d: chain broken (previous line removed or altered)", n)
		}
		if e.Seq != len(out)+1 {
			return out, prev, fmt.Errorf("line %d: unexpected sequence %d", n, e.Seq)
		}
		out = append(out, e)
		prev = l.Hash
	}
	return out, prev, sc.Err()
}
