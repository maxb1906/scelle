package seal

import (
	"archive/tar"
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"filippo.io/age"

	"github.com/maxb1906/scelle/internal/timeline"
)

// Reserved archive paths written by the session itself.
const (
	ManifestPath  = "manifest.json"
	SignaturePath = "manifest.json.sig"
	JournalPath   = "journal.jsonl"
)

// Config configures a sealing session.
type Config struct {
	OutDir     string
	BaseName   string // SCELLE_<HOST>_<YYYYMMDD-HHMMSSZ>
	Encryption Encryption
	// Signer is the kit signing key; nil means an ephemeral key.
	Signer ed25519.PrivateKey
	Now    func() time.Time
}

// Session owns one encrypted archive being written.
type Session struct {
	cfg     Config
	now     func() time.Time
	journal *Journal
	shared  *Shared

	tmpDir   string
	spillKey *age.X25519Identity

	mu       sync.Mutex // guards tar stream and files
	out      *os.File
	outHash  hash.Hash
	buf      *bufio.Writer
	enc      io.WriteCloser
	tw       *tar.Writer
	files    map[string]FileEntry
	closed   bool
	partPath string

	evMu   sync.Mutex
	events []timeline.Event
}

// Result is returned by Finish.
type Result struct {
	ArchivePath      string
	SidecarPath      string
	ArchiveSHA256    string
	ArchiveSize      int64
	ManifestSHA256   string
	SigningPublicKey string
	SigningKeyID     string
	EphemeralKey     bool
	Files            int
	JournalHead      string
}

// NewSession creates the output archive (as .part until Finish).
func NewSession(cfg Config) (*Session, error) {
	if err := cfg.Encryption.Valid(); err != nil {
		return nil, err
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if err := os.MkdirAll(cfg.OutDir, 0o700); err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp(cfg.OutDir, ".scelle-tmp-")
	if err != nil {
		return nil, err
	}
	spill, err := age.GenerateX25519Identity()
	if err != nil {
		return nil, err
	}
	recips, err := cfg.Encryption.ageRecipients()
	if err != nil {
		return nil, err
	}
	part := filepath.Join(cfg.OutDir, cfg.BaseName+".scelle.part")
	f, err := os.OpenFile(part, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		os.RemoveAll(tmp)
		return nil, err
	}
	s := &Session{
		cfg: cfg, now: cfg.Now, journal: NewJournal(cfg.Now), shared: NewShared(),
		tmpDir: tmp, spillKey: spill, out: f, outHash: sha256.New(),
		files: map[string]FileEntry{}, partPath: part,
	}
	s.buf = bufio.NewWriterSize(io.MultiWriter(f, s.outHash), 1<<20)
	s.enc, err = age.Encrypt(s.buf, recips...)
	if err != nil {
		s.Abort()
		return nil, err
	}
	s.tw = tar.NewWriter(s.enc)
	return s, nil
}

// Journal exposes the chained journal.
func (s *Session) Journal() *Journal { return s.journal }

// Shared exposes the cross-collector store.
func (s *Session) Shared() *Shared { return s.shared }

// Events returns a copy of all timeline events emitted so far.
func (s *Session) Events() []timeline.Event {
	s.evMu.Lock()
	defer s.evMu.Unlock()
	return append([]timeline.Event(nil), s.events...)
}

// Files returns the inventory so far, sorted by path.
func (s *Session) Files() []FileEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]FileEntry, 0, len(s.files))
	for _, f := range s.files {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// CleanName validates and normalises an archive path.
func CleanName(name string) (string, error) {
	n := strings.ReplaceAll(name, "\\", "/")
	n = path.Clean(n)
	if n == "" || n == "." || n == ".." || strings.HasPrefix(n, "../") || strings.HasPrefix(n, "/") ||
		strings.Contains(n, "\x00") || strings.Contains(n, ":") {
		return "", fmt.Errorf("invalid archive path %q", name)
	}
	return n, nil
}

// commit writes a buffered artefact into the tar stream.
func (s *Session) commit(collector, name string, b *spillBuffer, mod time.Time) (FileEntry, error) {
	defer b.cleanup()
	r, err := b.reader()
	if err != nil {
		return FileEntry{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return FileEntry{}, errors.New("archive already sealed")
	}
	if _, dup := s.files[name]; dup {
		return FileEntry{}, fmt.Errorf("duplicate archive path %q", name)
	}
	hdr := &tar.Header{
		Name: name, Mode: 0o600, Size: b.size, ModTime: mod.UTC(),
		Typeflag: tar.TypeReg, Format: tar.FormatPAX,
	}
	if err := s.tw.WriteHeader(hdr); err != nil {
		return FileEntry{}, err
	}
	if n, err := io.Copy(s.tw, r); err != nil {
		return FileEntry{}, err
	} else if n != b.size {
		return FileEntry{}, fmt.Errorf("%s: short spill read %d/%d", name, n, b.size)
	}
	fe := FileEntry{Path: name, SHA256: b.sum(), Size: b.size,
		CollectedAt: mod.UTC().Format(time.RFC3339Nano), Collector: collector}
	s.files[name] = fe
	return fe, nil
}

// Scope returns a Sink bound to one collector. Writes are refused once ctx is done.
func (s *Session) Scope(ctx context.Context, collector string) Sink {
	return &scopedSink{s: s, ctx: ctx, collector: collector}
}

// Abort removes everything written so far.
func (s *Session) Abort() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.out != nil {
		s.out.Close()
		os.Remove(s.partPath)
	}
	os.RemoveAll(s.tmpDir)
}

// Finish writes journal, manifest and signature, seals the archive and writes the sidecar hash.
func (s *Session) Finish(m Manifest) (*Result, error) {
	signer := s.cfg.Signer
	ephemeral := false
	if signer == nil {
		var err error
		_, signer, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		ephemeral = true
	}
	pub := signer.Public().(ed25519.PublicKey)
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	s.journal.Append(JournalEntry{Collector: "seal", Action: "seal_archive", Result: ResultInfo,
		Message: fmt.Sprintf("%d files, signing key %s (ephemeral=%v)", len(s.Files()), KeyFingerprint(pub), ephemeral)})

	jb := s.journal.Bytes()
	jbuf := newSpillBuffer(s.tmpDir, s.spillKey)
	jbuf.Write(jb)
	if _, err := s.commit("seal", JournalPath, jbuf, s.now()); err != nil {
		return nil, err
	}

	m.Format = FormatVersion
	m.Files = s.Files()
	m.Journal.Entries = s.journal.Len()
	m.Journal.LastHash = s.journal.LastHash()
	m.SigningPublicKey = pubB64
	mb, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	mbuf := newSpillBuffer(s.tmpDir, s.spillKey)
	mbuf.Write(mb)
	if _, err := s.commit("seal", ManifestPath, mbuf, s.now()); err != nil {
		return nil, err
	}
	sig := Signature{Algorithm: "ed25519", PublicKey: pubB64, Ephemeral: ephemeral,
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(signer, mb))}
	sb, _ := json.MarshalIndent(sig, "", "  ")
	sbuf := newSpillBuffer(s.tmpDir, s.spillKey)
	sbuf.Write(sb)
	if _, err := s.commit("seal", SignaturePath, sbuf, s.now()); err != nil {
		return nil, err
	}

	s.mu.Lock()
	s.closed = true
	err = errors.Join(s.tw.Close(), s.enc.Close(), s.buf.Flush())
	if err == nil {
		err = s.out.Sync()
	}
	err = errors.Join(err, s.out.Close())
	s.out = nil
	s.mu.Unlock()
	os.RemoveAll(s.tmpDir)
	if err != nil {
		os.Remove(s.partPath)
		return nil, err
	}
	final := filepath.Join(s.cfg.OutDir, s.cfg.BaseName+".scelle")
	if err := os.Rename(s.partPath, final); err != nil {
		return nil, err
	}
	sum := hex.EncodeToString(s.outHash.Sum(nil))
	st, _ := os.Stat(final)
	side := filepath.Join(s.cfg.OutDir, s.cfg.BaseName+".sha256")
	msum := sha256.Sum256(mb)
	if err := os.WriteFile(side, []byte(sum+"  "+filepath.Base(final)+"\n"), 0o600); err != nil {
		return nil, err
	}
	return &Result{
		ArchivePath: final, SidecarPath: side, ArchiveSHA256: sum, ArchiveSize: st.Size(),
		ManifestSHA256: hex.EncodeToString(msum[:]), SigningPublicKey: pubB64,
		SigningKeyID: KeyFingerprint(pub), EphemeralKey: ephemeral, Files: len(m.Files) + 2,
		JournalHead: m.Journal.LastHash,
	}, nil
}

// TempDir is the session scratch folder (on the output media).
func (s *Session) TempDir() string { return s.tmpDir }
