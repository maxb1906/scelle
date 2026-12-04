//go:build linux

package linuxlogs

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/collect/collecttest"
	"github.com/maxb1906/scelle/internal/collect/linuxfs"
	"github.com/maxb1906/scelle/internal/timeline"
)

func TestParseTime(t *testing.T) {
	ref := time.Date(2027, 1, 2, 10, 0, 0, 0, time.Local)
	tm, rest, ok := ParseTime("Dec 31 23:59:59 srv sshd[1]: x", ref)
	if !ok || tm.Year() != 2026 || !strings.HasPrefix(rest, "srv") {
		t.Fatal(tm, rest)
	}
	tm, _, ok = ParseTime("2026-12-03T10:00:00.123+01:00 srv sudo: x", ref)
	if !ok || tm.Hour() != 9 {
		t.Fatal(tm)
	}
}

func TestCollect(t *testing.T) {
	root := t.TempDir()
	t.Setenv("SCELLE_PROCROOT", root)
	now := time.Now()
	var b strings.Builder
	for i := 0; i < 25; i++ {
		fmt.Fprintf(&b, "%s srv sshd[%d]: Failed password for invalid user admin from 198.51.100.7 port 4%03d ssh2\n", now.Add(-time.Hour).Format(time.RFC3339), 100+i, i)
	}
	fmt.Fprintf(&b, "%s srv sshd[200]: Accepted password for root from 198.51.100.7 port 5000 ssh2\n", now.Add(-50*time.Minute).Format(time.RFC3339))
	fmt.Fprintf(&b, "%s srv sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id\n", now.Add(-40*time.Minute).Format(time.RFC3339))
	fmt.Fprintf(&b, "%s srv useradd[300]: new user: name=backup2, UID=0\n", now.Add(-30*time.Minute).Format(time.RFC3339))
	fmt.Fprintf(&b, "%s srv sshd[1]: Accepted publickey for bob from 10.0.0.2 port 1 ssh2\n", now.Add(-100*time.Hour).Format(time.RFC3339))
	linuxfs.Fixture(root, map[string]string{"/var/log/auth.log": b.String(), "/root/.bash_history": "wget http://x/a\n", "/var/log/journal/x/system.journal": "bin"})
	ctx := collect.WithOptions(context.Background(), collect.Options{Start: now, Window: 48 * time.Hour})
	s := collecttest.New()
	if err := (collector{}).Collect(ctx, s); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]timeline.Marking{}
	for _, e := range s.Events {
		kinds[e.Type] = timeline.Max(kinds[e.Type], e.Marking)
	}
	if len(s.Events) != 5 || kinds["connexion_ssh"] != timeline.Suspicious || kinds["echec_ssh"] != timeline.ToCheck || kinds["sudo"] != timeline.Info || kinds["compte"] != timeline.ToCheck {
		t.Fatalf("%d %v", len(s.Events), kinds)
	}
	if _, ok := s.Files["journaux_linux/var/log/auth.log"]; !ok {
		t.Fatal("auth.log non copié")
	}
	if _, ok := s.Files["historiques/root/.bash_history"]; !ok {
		t.Fatal("historique")
	}
	if v, _ := s.Shared().Get(collect.KeyPartial); v == nil {
		t.Fatal("lacune journald")
	}
}
