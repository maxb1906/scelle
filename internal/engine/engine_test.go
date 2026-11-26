package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/timeline"
)

type fakeCollector struct{}

func (fakeCollector) Name() string     { return "fake" }
func (fakeCollector) Volatility() int  { return collect.TierProcess }
func (fakeCollector) NeedsAdmin() bool { return false }
func (fakeCollector) Collect(ctx context.Context, out seal.Sink) error {
	out.Timeline(timeline.Event{Time: time.Now().Add(-time.Hour), Source: "processus", Description: "evil", Marking: timeline.Suspicious})
	return out.WriteJSON("processus/processus.json", []string{"x"})
}

func TestRunProducesVerifiableArchive(t *testing.T) {
	id, _ := age.GenerateX25519Identity()
	out := t.TempDir()
	res, err := Run(context.Background(), Request{
		OutDir: out, Case: seal.CaseInfo{Number: "2026-042", Operator: "Max", Reason: "test"},
		Profile: collect.Fast, Window: 48 * time.Hour, Mode: "cli",
		Encryption: seal.Encryption{Recipients: []age.Recipient{id.Recipient()}, RecipientStrings: []string{id.Recipient().String()}},
		RefTime:    time.Now().Add(-90 * time.Second), RefTakenAt: time.Now(),
		Collectors: []collect.Collector{fakeCollector{}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Summary.Suspicious != 1 || res.Manifest.Host.ClockOffsetSeconds == nil {
		t.Fatalf("%+v", res.Summary)
	}
	if !strings.HasPrefix(filepath.Base(res.Result.ArchivePath), "SCELLE_") || !strings.HasSuffix(res.Result.ArchivePath, "Z.scelle") {
		t.Fatal(res.Result.ArchivePath)
	}
	fiche, err := os.ReadFile(res.FichePath)
	if err != nil || !strings.Contains(string(fiche), res.Result.ArchiveSHA256[:8]) {
		t.Fatal("outer fiche lacks the archive hash")
	}
	x := filepath.Join(t.TempDir(), "x")
	rep, err := seal.Verify(res.Result.ArchivePath, seal.VerifyOptions{Identities: []age.Identity{id}, ExtractTo: x})
	if err != nil || !rep.OK {
		t.Fatalf("%v %+v", err, rep)
	}
	for _, f := range []string{"timeline.html", "timeline.csv", "timeline-complete.csv", "fiche-scelle.html", "journal.jsonl", "manifest.json", "manifest.json.sig", "processus/processus.json"} {
		if _, err := os.Stat(filepath.Join(x, f)); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	ents, _ := os.ReadDir(out)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".scelle-tmp") || strings.HasSuffix(e.Name(), ".part") {
			t.Errorf("leftover %s", e.Name())
		}
	}
}

func TestWindowLabelAndBaseName(t *testing.T) {
	if WindowLabel(48*time.Hour) != "48h" || WindowLabel(7*24*time.Hour) != "7j" || WindowLabel(0) != "tout" {
		t.Fatal("labels")
	}
	if n := BaseName("pc-01.corp", time.Date(2026, 11, 26, 14, 3, 0, 0, time.UTC)); n != "SCELLE_PC-01.CORP_20261126-140300Z" {
		t.Fatal(n)
	}
}

func TestCancelProducesNoArchive(t *testing.T) {
	out := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Run(ctx, Request{OutDir: out, Encryption: seal.Encryption{Passphrase: "correct horse battery"},
		Collectors: []collect.Collector{fakeCollector{}}}, nil)
	if err == nil {
		t.Fatal("cancelled run succeeded")
	}
	if ents, _ := os.ReadDir(out); len(ents) != 0 {
		t.Fatalf("files left: %v", ents)
	}
}
