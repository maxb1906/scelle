package process

import (
	"strings"
	"testing"
	"time"
)

func TestLinkParentsPIDReuse(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ps := []Proc{
		{PID: 10, Name: "explorer.exe", Created: t0},
		{PID: 20, PPID: 10, Name: "cmd.exe", Created: t0.Add(time.Minute)},
		// PID 30 was the real parent of 40 but died; 30 was recycled later.
		{PID: 30, Name: "new.exe", Created: t0.Add(time.Hour)},
		{PID: 40, PPID: 30, Name: "evil.exe", Created: t0.Add(10 * time.Minute)},
		{PID: 50, PPID: 999, Name: "orphan.exe", Created: t0},
	}
	LinkParents(ps)
	if !ps[1].ParentAlive || ps[1].ParentName != "explorer.exe" {
		t.Fatal("cmd parent not linked")
	}
	if ps[3].ParentAlive {
		t.Fatal("recycled PID treated as parent")
	}
	if ps[4].ParentAlive {
		t.Fatal("missing parent treated as alive")
	}
	tree := Tree(ps)
	if !strings.Contains(tree, "  20 cmd.exe") || !strings.Contains(tree, "40 evil.exe 2026-01-01 00:10:00Z  (parent 30 disparu)") {
		t.Fatalf("tree:\n%s", tree)
	}
}
