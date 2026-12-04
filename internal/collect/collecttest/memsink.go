// Package collecttest provides an in-memory seal.Sink for collector tests.
package collecttest

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"sync"

	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/timeline"
)

// Sink records everything a collector produces.
type Sink struct {
	mu     sync.Mutex
	Files  map[string][]byte
	Events []timeline.Event
	Logs   []string
	shared *seal.Shared
}

// New returns an empty sink.
func New() *Sink { return &Sink{Files: map[string][]byte{}, shared: seal.NewShared()} }

type wc struct {
	bytes.Buffer
	s    *Sink
	name string
}

func (w *wc) Close() error {
	w.s.mu.Lock()
	w.s.Files[w.name] = w.Bytes()
	w.s.mu.Unlock()
	return nil
}

func (s *Sink) Create(name string) (io.WriteCloser, error) { return &wc{s: s, name: name}, nil }
func (s *Sink) WriteJSON(name string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.Files[name] = b
	s.mu.Unlock()
	return nil
}
func (s *Sink) CopyFile(name, src string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.Files[name] = b
	s.mu.Unlock()
	return nil
}
func (s *Sink) CopyFrom(name string, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.Files[name] = b
	s.mu.Unlock()
	return nil
}
func (s *Sink) TempPath(pattern string) (string, error) {
	f, err := os.CreateTemp("", pattern)
	if err != nil {
		return "", err
	}
	f.Close()
	return f.Name(), nil
}
func (s *Sink) Ingest(name, tmp string) error {
	defer os.Remove(tmp)
	return s.CopyFile(name, tmp)
}
func (s *Sink) Log(action, result, msg string) {
	s.mu.Lock()
	s.Logs = append(s.Logs, action+" "+result+" "+msg)
	s.mu.Unlock()
}
func (s *Sink) Timeline(evs ...timeline.Event) {
	s.mu.Lock()
	s.Events = append(s.Events, evs...)
	s.mu.Unlock()
}
func (s *Sink) Shared() *seal.Shared { return s.shared }

// JSON decodes a stored JSON file.
func (s *Sink) JSON(name string, v any) error { return json.Unmarshal(s.Files[name], v) }
