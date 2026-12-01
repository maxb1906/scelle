package main

import (
	"testing"

	"filippo.io/age"

	"github.com/maxb1906/socle/v2/suite/conformance"
)

// TestSuiteConformance checks "scelle suite" with the suite kit (on Linux the
// Windows collectors are unavailable: the collection is partial but sealed).
func TestSuiteConformance(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the exe")
	}
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	exe := conformance.Build(t, ".", "")
	r := conformance.Test(t, conformance.Options{Command: []string{exe}, Tool: "scelle",
		Params: map[string]any{"recipients": []string{id.Recipient().String()}, "case": "T-1", "console_footprint": []string{"Session WinRM depuis CONSOLE"}}})
	if len(r.Results) != 1 || len(r.Results[0].Artifacts) != 3 {
		t.Fatalf("result: %+v", r.Results)
	}
}
