package seal

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/maxb1906/scelle/internal/timeline"
)

// Sink is the only way a collector produces output. Every file written
// through it is hashed (SHA-256) and recorded in the chained journal.
type Sink interface {
	// Create opens a new archive file; it is hashed and committed on Close.
	Create(name string) (io.WriteCloser, error)
	// WriteJSON stores v as indented JSON.
	WriteJSON(name string, v any) error
	// CopyFile copies a file of the analysed machine into the archive (read-only open).
	CopyFile(name, src string) error
	// CopyFrom stores the content of r.
	CopyFrom(name string, r io.Reader) error
	// TempPath returns a path on the output media for APIs that can only
	// write to a file path (e.g. EvtExportLog). Use Ingest afterwards.
	TempPath(pattern string) (string, error)
	// Ingest moves a temporary file into the archive and deletes it.
	Ingest(name, tmp string) error
	// Log records an action in the journal.
	Log(action, result, msg string)
	// Timeline adds normalised events.
	Timeline(evs ...timeline.Event)
	// Shared is the cross-collector store (e.g. network → process).
	Shared() *Shared
}

// ErrScopeClosed is returned when a collector writes after its deadline.
var ErrScopeClosed = errors.New("collector deadline exceeded: write refused")

type scopedSink struct {
	s         *Session
	ctx       interface{ Err() error }
	collector string
}

func (k *scopedSink) check() error {
	if k.ctx.Err() != nil {
		return ErrScopeClosed
	}
	return nil
}

type sinkWriter struct {
	k      *scopedSink
	name   string
	b      *spillBuffer
	start  time.Time
	closed bool
	err    error
}

func (w *sinkWriter) Write(p []byte) (int, error) {
	if w.closed {
		return 0, errors.New("write after close")
	}
	n, err := w.b.Write(p)
	if err != nil && w.err == nil {
		w.err = err
	}
	return n, err
}

func (w *sinkWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	if w.err != nil {
		w.b.cleanup()
		w.k.journalWrite(w.name, FileEntry{}, w.start, w.err)
		return w.err
	}
	if err := w.k.check(); err != nil {
		w.b.cleanup()
		w.k.journalWrite(w.name, FileEntry{}, w.start, err)
		return err
	}
	fe, err := w.k.s.commit(w.k.collector, w.name, w.b, w.k.s.now())
	w.k.journalWrite(w.name, fe, w.start, err)
	return err
}

func (k *scopedSink) journalWrite(name string, fe FileEntry, start time.Time, err error) {
	e := JournalEntry{Collector: k.collector, Action: "write", Artifact: name,
		DurationMS: time.Since(start).Milliseconds()}
	if err != nil {
		e.Result, e.Message = ResultError, err.Error()
	} else {
		e.Result, e.SHA256, e.Size = ResultOK, fe.SHA256, fe.Size
	}
	k.s.journal.Append(e)
}

func (k *scopedSink) Create(name string) (io.WriteCloser, error) {
	n, err := CleanName(name)
	if err != nil {
		return nil, err
	}
	if n == ManifestPath || n == SignaturePath || n == JournalPath {
		return nil, fmt.Errorf("%s is reserved", n)
	}
	if err := k.check(); err != nil {
		return nil, err
	}
	return &sinkWriter{k: k, name: n, b: newSpillBuffer(k.s.tmpDir, k.s.spillKey), start: time.Now()}, nil
}

func (k *scopedSink) WriteJSON(name string, v any) error {
	w, err := k.Create(name)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		w.(*sinkWriter).err = err
	}
	return w.Close()
}

func (k *scopedSink) CopyFrom(name string, r io.Reader) error {
	w, err := k.Create(name)
	if err != nil {
		return err
	}
	if _, err := io.Copy(w, r); err != nil {
		w.(*sinkWriter).err = err
	}
	return w.Close()
}

func (k *scopedSink) CopyFile(name, src string) error {
	f, err := openReadOnly(src)
	if err != nil {
		k.Log("copy", ResultError, fmt.Sprintf("%s: %v", src, err))
		return err
	}
	defer f.Close()
	return k.CopyFrom(name, f)
}

func (k *scopedSink) TempPath(pattern string) (string, error) {
	f, err := os.CreateTemp(k.s.tmpDir, pattern)
	if err != nil {
		return "", err
	}
	p := f.Name()
	f.Close()
	// Many Windows APIs refuse to overwrite: hand over a free name.
	os.Remove(p)
	return p, nil
}

func (k *scopedSink) Ingest(name, tmp string) error {
	abs, _ := filepath.Abs(tmp)
	if rel, err := filepath.Rel(k.s.tmpDir, abs); err != nil || rel == ".." || len(rel) > 1 && rel[:2] == ".." {
		return fmt.Errorf("ingest: %s is not a session temporary file", tmp)
	}
	defer os.Remove(tmp)
	f, err := os.Open(tmp)
	if err != nil {
		return err
	}
	defer f.Close()
	return k.CopyFrom(name, f)
}

func (k *scopedSink) Log(action, result, msg string) {
	k.s.journal.Append(JournalEntry{Collector: k.collector, Action: action, Result: result, Message: msg})
}

func (k *scopedSink) Timeline(evs ...timeline.Event) {
	if k.check() != nil {
		return
	}
	k.s.evMu.Lock()
	for i := range evs {
		if evs[i].Marking == "" {
			evs[i].Marking = timeline.Info
		}
		evs[i].Time = evs[i].Time.UTC()
	}
	k.s.events = append(k.s.events, evs...)
	k.s.evMu.Unlock()
}

func (k *scopedSink) Shared() *Shared { return k.s.shared }

// Shared is a concurrency-safe key/value store between collectors.
type Shared struct {
	mu sync.RWMutex
	m  map[string]any
}

func NewShared() *Shared { return &Shared{m: map[string]any{}} }

func (s *Shared) Put(key string, v any) { s.mu.Lock(); s.m[key] = v; s.mu.Unlock() }

func (s *Shared) Get(key string) (any, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.m[key]
	return v, ok
}

// AppendString appends to a []string value (used for partial-collection reasons).
func (s *Shared) AppendString(key, v string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, _ := s.m[key].([]string)
	s.m[key] = append(cur, v)
}

// Strings returns a copy of a []string value.
func (s *Shared) Strings(key string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cur, _ := s.m[key].([]string)
	return append([]string(nil), cur...)
}
