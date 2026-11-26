package browser

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/timeline"
)

func write(t *testing.T, p, s string) {
	os.MkdirAll(filepath.Dir(p), 0o700)
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestChromiumAndFirefox(t *testing.T) {
	home := t.TempDir()
	prof := filepath.Join(home, native(`AppData\Local\Google\Chrome\User Data`), "Default")
	write(t, filepath.Join(prof, "Secure Preferences"), `{"extensions":{"settings":{
	 "aaaa":{"location":1,"from_webstore":true,"install_time":"13377000000000000","state":1},
	 "bbbb":{"location":4,"install_time":"13377000000000000","path":"`+filepath.ToSlash(filepath.Join(home, "dev"))+`"},
	 "cccc":{"location":5}}}}`)
	write(t, filepath.Join(prof, "Extensions", "aaaa", "1.0_0", "manifest.json"), `{"name":"__MSG_n__","version":"1.0","default_locale":"fr","permissions":["storage"]}`)
	write(t, filepath.Join(prof, "Extensions", "aaaa", "1.0_0", "_locales", "fr", "messages.json"), `{"n":{"message":"Bloqueur"}}`)
	write(t, filepath.Join(home, "dev", "manifest.json"), `{"name":"Stealer","version":"0.1","permissions":["cookies","webRequest"],"host_permissions":["<all_urls>"]}`)
	write(t, filepath.Join(home, native(`AppData\Roaming\Mozilla\Firefox\Profiles`), "x.default", "extensions.json"),
		`{"addons":[{"id":"ub@x","version":"2","type":"extension","location":"app-profile","active":true,"installDate":1764000000000,"sourceURI":"https://addons.mozilla.org/f","signedState":2,"defaultLocale":{"name":"uBlock"}},
		 {"id":"sys@x","type":"extension","location":"app-system-defaults"}]}`)

	sess, err := seal.NewSession(seal.Config{OutDir: t.TempDir(), BaseName: "T", Encryption: seal.Encryption{Passphrase: "correct horse battery"}})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Abort()
	if err := collectProfiles(context.Background(), sess.Scope(context.Background(), "navigateurs"), map[string]string{"bob": home}); err != nil {
		t.Fatal(err)
	}
	evs := sess.Events()
	byName := map[string]timeline.Event{}
	for _, e := range evs {
		byName[e.Description] = e
	}
	if len(evs) != 3 {
		t.Fatalf("events: %d %+v", len(evs), evs)
	}
	var sus, store int
	for _, e := range evs {
		if e.Marking == timeline.Suspicious {
			sus++
		}
		if e.Marking == timeline.Info {
			store++
		}
		if e.Time.Before(time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)) {
			t.Errorf("bad time %v", e.Time)
		}
	}
	if sus != 1 || store != 2 {
		t.Fatalf("markings sus=%d info=%d: %+v", sus, store, evs)
	}
	found := false
	for _, f := range sess.Files() {
		if f.Path == "navigateurs/extensions.json" {
			found = true
		}
	}
	if !found {
		t.Fatal("extensions.json not written")
	}
	ok := false
	for d := range byName {
		if strings.Contains(d, "Bloqueur 1.0") {
			ok = true
		}
	}
	if !ok {
		t.Fatalf("localised name not resolved: %v", byName)
	}
}
