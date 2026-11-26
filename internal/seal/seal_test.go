package seal

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/maxb1906/scelle/internal/timeline"
)

func newTestSession(t *testing.T, enc Encryption) (*Session, string) {
	t.Helper()
	dir := t.TempDir()
	s, err := NewSession(Config{OutDir: dir, BaseName: "SCELLE_TEST_20260101-000000Z", Encryption: enc})
	if err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func buildArchive(t *testing.T, enc Encryption) (*Result, string) {
	s, dir := newTestSession(t, enc)
	k := s.Scope(context.Background(), "dummy")
	if err := k.WriteJSON("systeme/info.json", map[string]string{"host": "TEST"}); err != nil {
		t.Fatal(err)
	}
	big := bytes.Repeat([]byte("0123456789abcdef"), (spillThreshold/16)+1024) // forces a spill
	if err := k.CopyFrom("brut/big.bin", bytes.NewReader(big)); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(t.TempDir(), "src.txt")
	os.WriteFile(src, []byte("hello"), 0o600)
	if err := k.CopyFile("brut/src.txt", src); err != nil {
		t.Fatal(err)
	}
	tmp, _ := k.TempPath("evtx-*.tmp")
	os.WriteFile(tmp, []byte("evtx"), 0o600)
	if err := k.Ingest("brut/log.evtx", tmp); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Fatal("temp file not removed")
	}
	k.Timeline(timeline.Event{Time: time.Now(), Source: "test", Description: "x"})
	if err := k.WriteJSON("manifest.json", 1); err == nil {
		t.Fatal("reserved path accepted")
	}
	res, err := s.Finish(Manifest{Tool: ToolInfo{Name: "scelle"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.TempDir()); !os.IsNotExist(err) {
		t.Fatal("temp dir left behind")
	}
	return res, dir
}

func TestRoundTripRecipient(t *testing.T) {
	id, _ := age.GenerateX25519Identity()
	res, dir := buildArchive(t, Encryption{Recipients: []age.Recipient{id.Recipient()}})
	out := filepath.Join(dir, "x")
	rep, err := Verify(res.ArchivePath, VerifyOptions{Identities: []age.Identity{id}, ExtractTo: out})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK {
		t.Fatalf("verify failed: %+v", rep.Checks)
	}
	if rep.ArchiveSHA256 != res.ArchiveSHA256 {
		t.Fatal("archive hash mismatch")
	}
	b, err := os.ReadFile(filepath.Join(out, "brut", "src.txt"))
	if err != nil || string(b) != "hello" {
		t.Fatalf("extract: %v %q", err, b)
	}
	if fi, _ := os.Stat(filepath.Join(out, "brut", "big.bin")); fi.Size() <= spillThreshold {
		t.Fatal("big file truncated")
	}
	// Wrong key.
	other, _ := age.GenerateX25519Identity()
	rep, _ = Verify(res.ArchivePath, VerifyOptions{Identities: []age.Identity{other}})
	if rep.OK {
		t.Fatal("wrong key accepted")
	}
}

func TestPassphrase(t *testing.T) {
	res, _ := buildArchive(t, Encryption{Passphrase: "correct horse battery"})
	ids, _ := PassphraseIdentity("correct horse battery")
	rep, err := Verify(res.ArchivePath, VerifyOptions{Identities: ids})
	if err != nil || !rep.OK {
		t.Fatalf("%v %+v", err, rep)
	}
	if err := (Encryption{Passphrase: "short"}).Valid(); err == nil {
		t.Fatal("short passphrase accepted")
	}
	if err := (Encryption{}).Valid(); err == nil {
		t.Fatal("no encryption accepted")
	}
}

// Any altered byte must be detected.
func TestTamperEveryRegion(t *testing.T) {
	id, _ := age.GenerateX25519Identity()
	res, _ := buildArchive(t, Encryption{Recipients: []age.Recipient{id.Recipient()}})
	orig, _ := os.ReadFile(res.ArchivePath)
	for _, off := range []int{10, 200, len(orig) / 3, len(orig) / 2, len(orig) - 20, len(orig) - 1} {
		b := append([]byte(nil), orig...)
		b[off] ^= 0x01
		os.WriteFile(res.ArchivePath, b, 0o600)
		rep, err := Verify(res.ArchivePath, VerifyOptions{Identities: []age.Identity{id}})
		if err == nil && rep.OK {
			t.Fatalf("tamper at offset %d not detected", off)
		}
	}
	// Appended data changes the sidecar hash.
	os.WriteFile(res.ArchivePath, append(append([]byte(nil), orig...), 0), 0o600)
	rep, _ := Verify(res.ArchivePath, VerifyOptions{Identities: []age.Identity{id}})
	if rep.OK {
		t.Fatal("appended byte not detected")
	}
}

func TestJournalChain(t *testing.T) {
	j := NewJournal(nil)
	for i := 0; i < 5; i++ {
		j.Append(JournalEntry{Collector: "c", Action: "a", Result: ResultOK})
	}
	entries, head, err := VerifyJournal(bytes.NewReader(j.Bytes()))
	if err != nil || len(entries) != 5 || head != j.LastHash() {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(j.Bytes())), "\n")
	// Remove a line.
	cut := strings.Join(append(append([]string{}, lines[:2]...), lines[3:]...), "\n")
	if _, _, err := VerifyJournal(strings.NewReader(cut)); err == nil {
		t.Fatal("removed line not detected")
	}
	// Modify a line.
	mod := strings.Replace(string(j.Bytes()), `"result":"ok"`, `"result":"ko"`, 1)
	if _, _, err := VerifyJournal(strings.NewReader(mod)); err == nil {
		t.Fatal("modified line not detected")
	}
}

func TestScopeDeadline(t *testing.T) {
	s, _ := newTestSession(t, Encryption{Passphrase: "correct horse battery"})
	defer s.Abort()
	ctx, cancel := context.WithCancel(context.Background())
	k := s.Scope(ctx, "slow")
	w, _ := k.Create("a.txt")
	cancel()
	io.WriteString(w, "late")
	if err := w.Close(); err != ErrScopeClosed {
		t.Fatalf("late write accepted: %v", err)
	}
	if len(s.Files()) != 0 {
		t.Fatal("late file committed")
	}
}

func TestCleanName(t *testing.T) {
	for _, bad := range []string{"", "..", "../x", "/", "a/\x00"} {
		if n, err := CleanName(bad); err == nil {
			t.Errorf("%q accepted as %q", bad, n)
		}
	}
	if n, _ := CleanName(`a\b\..\c`); n != "a/c" {
		t.Fatal(n)
	}
}

func TestKit(t *testing.T) {
	g, err := GenerateKit("client")
	if err != nil {
		t.Fatal(err)
	}
	r, err := g.Kit.ParsedRecipients()
	if err != nil || len(r) != 1 {
		t.Fatal(err)
	}
	sk, err := g.Kit.Signer()
	if err != nil || sk == nil {
		t.Fatal(err)
	}
}
