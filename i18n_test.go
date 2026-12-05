package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestFrontendI18n checks that every literal t('…') key of the interface has
// a Dutch and an English translation with the same {variables}.
func TestFrontendI18n(t *testing.T) {
	b, err := os.ReadFile("frontend/src/lib/i18n.json")
	if err != nil {
		t.Fatal(err)
	}
	var dict map[string]struct{ NL, EN, DE string }
	if err := json.Unmarshal(b, &dict); err != nil {
		t.Fatal(err)
	}
	vars := regexp.MustCompile(`\{\w+\}`)
	for k, v := range dict {
		if v.NL == "" || v.EN == "" || v.DE == "" {
			t.Errorf("%q: missing translation", k)
		}
		if strings.Join(vars.FindAllString(k, -1), "") != strings.Join(vars.FindAllString(v.NL, -1), "") ||
			strings.Join(vars.FindAllString(k, -1), "") != strings.Join(vars.FindAllString(v.EN, -1), "") ||
			strings.Join(vars.FindAllString(k, -1), "") != strings.Join(vars.FindAllString(v.DE, -1), "") {
			t.Errorf("%q: variables differ", k)
		}
	}
	re := regexp.MustCompile(`\bt\((?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)")`)
	files, _ := filepath.Glob("frontend/src/*.svelte")
	more, _ := filepath.Glob("frontend/src/lib/*.svelte")
	n := 0
	for _, f := range append(files, more...) {
		src, _ := os.ReadFile(f)
		for _, m := range re.FindAllStringSubmatch(string(src), -1) {
			k := m[1] + m[2]
			n++
			if _, ok := dict[k]; !ok {
				t.Errorf("%s: %q not translated", f, k)
			}
		}
	}
	if n < 50 {
		t.Fatalf("only %d keys found", n)
	}
}
