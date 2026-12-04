//go:build windows

package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/engine"
	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/version"
	"github.com/maxb1906/scelle/internal/winutil"
)

// App is bound to the frontend.
type App struct {
	ctx        context.Context
	webviewDir string

	mu      sync.Mutex
	running bool
	outcome *engine.Outcome
	cancel  context.CancelFunc
}

// NewApp creates the application.
func NewApp(webviewDir string) *App { return &App{webviewDir: webviewDir} }

func (a *App) startup(ctx context.Context) { a.ctx = ctx }

// KitInfo describes the encryption kit found next to the executable.
type KitInfo struct {
	Found      bool     `json:"found"`
	Path       string   `json:"path"`
	Label      string   `json:"label"`
	Recipients []string `json:"recipients"`
	SignerID   string   `json:"signerId"`
	Error      string   `json:"error,omitempty"`
}

// EnvInfo is shown on the first screens.
type EnvInfo struct {
	Version     string          `json:"version"`
	Hostname    string          `json:"hostname"`
	Elevated    bool            `json:"elevated"`
	ExeDir      string          `json:"exeDir"`
	Drives      []winutil.Drive `json:"drives"`
	DefaultDest string          `json:"defaultDest"`
	Kit         KitInfo         `json:"kit"`
	WebviewDir  string          `json:"webviewDir"`
	UTCNow      string          `json:"utcNow"`
	TZOffsetMin int             `json:"tzOffsetMin"`
}

func loadKit() KitInfo {
	p := kitPath()
	k := KitInfo{Path: p}
	kit, err := seal.LoadKit(p)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			k.Error = err.Error()
		}
		return k
	}
	if _, err := kit.ParsedRecipients(); err != nil {
		k.Error = err.Error()
		return k
	}
	k.Found, k.Label, k.Recipients = len(kit.Recipients) > 0, kit.Label, kit.Recipients
	if s, err := kit.Signer(); err == nil && s != nil {
		k.SignerID = seal.KeyFingerprint(s.Public().(ed25519.PublicKey))
	} else if err != nil {
		k.Error = err.Error()
	}
	return k
}

// Environment returns machine and kit information.
func (a *App) Environment() EnvInfo {
	h, _ := os.Hostname()
	exe, _ := os.Executable()
	dir := filepath.Dir(exe)
	env := EnvInfo{Version: version.Version, Hostname: h, Elevated: winutil.IsElevated(), ExeDir: dir,
		Drives: winutil.Drives(), Kit: loadKit(), WebviewDir: a.webviewDir, UTCNow: time.Now().UTC().Format(time.RFC3339)}
	_, off := time.Now().Zone()
	env.TZOffsetMin = off / 60
	if sys, _ := winutil.OnSystemVolume(dir); !sys {
		env.DefaultDest = dir
	} else {
		for _, d := range env.Drives {
			if !d.System && (d.Type == "removable" || d.Type == "fixed") {
				env.DefaultDest = d.Root
				break
			}
		}
	}
	return env
}

// DestCheck is the result of CheckDestination.
type DestCheck struct {
	OK        bool   `json:"ok"`
	System    bool   `json:"system"`
	Exists    bool   `json:"exists"`
	FreeBytes uint64 `json:"freeBytes"`
	Message   string `json:"message"`
}

// CheckDestination validates an output folder.
func (a *App) CheckDestination(path string) DestCheck {
	path = strings.TrimSpace(path)
	if path == "" {
		return DestCheck{Message: "Choisir un dossier de sortie."}
	}
	sys, _ := winutil.OnSystemVolume(path)
	c := DestCheck{System: sys}
	if st, err := os.Stat(path); err == nil && st.IsDir() {
		c.Exists = true
	}
	for _, d := range winutil.Drives() {
		if strings.HasPrefix(strings.ToUpper(path), strings.ToUpper(d.Root)) {
			c.FreeBytes = d.FreeBytes
		}
	}
	switch {
	case sys:
		c.Message = "Volume système de la machine analysée : écrire ici modifierait les traces. Utiliser une clé USB ou un partage."
	case c.FreeBytes > 0 && c.FreeBytes < 512<<20:
		c.OK, c.Message = true, "Attention : moins de 512 Mo libres."
	default:
		c.OK = true
	}
	return c
}

// CollectRequest comes from the frontend.
type CollectRequest struct {
	CaseNumber  string `json:"caseNumber"`
	Operator    string `json:"operator"`
	Reason      string `json:"reason"`
	RefTime     string `json:"refTime"`    // RFC 3339 read by the operator on a trusted clock (optional)
	RefTakenAt  string `json:"refTakenAt"` // system time (RFC 3339) when the operator validated it
	OutDir      string `json:"outDir"`
	ForceSystem bool   `json:"forceSystem"`
	Profile     string `json:"profile"`
	Window      string `json:"window"`
	Passphrase  string `json:"passphrase"`
}

// StartCollection runs a collection in the background; progress is emitted as events.
func (a *App) StartCollection(r CollectRequest) error {
	a.mu.Lock()
	if a.running {
		a.mu.Unlock()
		return errors.New("une collecte est déjà en cours")
	}
	a.running, a.outcome = true, nil
	a.mu.Unlock()

	fail := func(err error) error {
		a.mu.Lock()
		a.running = false
		a.mu.Unlock()
		return err
	}
	win, err := ParseWindow(r.Window)
	if err != nil {
		return fail(err)
	}
	prof := collect.Fast
	if r.Profile == string(collect.Full) {
		prof = collect.Full
	}
	if err := engine.CheckOutDir(r.OutDir, r.ForceSystem); err != nil {
		return fail(err)
	}
	usePass := r.Passphrase != ""
	enc, kit, err := resolveEncryption("", nil, usePass, r.Passphrase)
	if err != nil {
		return fail(err)
	}
	req := engine.Request{OutDir: r.OutDir, Profile: prof, Window: win, Encryption: enc,
		Case:              seal.CaseInfo{Number: r.CaseNumber, Operator: r.Operator, Reason: r.Reason},
		ForceSystemVolume: r.ForceSystem, Mode: "gui", WebviewDataPath: a.webviewDir}
	if kit != nil && !usePass {
		if req.Signer, err = kit.Signer(); err != nil {
			return fail(err)
		}
	}
	if r.RefTime != "" {
		t, err := time.Parse(time.RFC3339, r.RefTime)
		if err != nil {
			return fail(fmt.Errorf("heure de référence invalide : %w", err))
		}
		req.RefTime, req.RefTakenAt = t, time.Now()
		if tk, err := time.Parse(time.RFC3339Nano, r.RefTakenAt); err == nil {
			req.RefTakenAt = tk
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.mu.Lock()
	a.cancel = cancel
	a.mu.Unlock()
	go func() {
		defer cancel()
		out, err := engine.Run(ctx, req, func(p collect.Progress) {
			runtime.EventsEmit(a.ctx, "progress", p)
		})
		a.mu.Lock()
		a.running, a.outcome = false, out
		a.mu.Unlock()
		if err != nil {
			runtime.EventsEmit(a.ctx, "failed", err.Error())
			return
		}
		runtime.EventsEmit(a.ctx, "done", out)
	}()
	return nil
}

// Cancel stops a running collection (the archive is not produced).
func (a *App) Cancel() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cancel != nil {
		a.cancel()
	}
}

// Collectors lists the collectors for the progress screen.
func (a *App) Collectors() []map[string]any {
	var out []map[string]any
	for _, c := range collect.Registered() {
		out = append(out, map[string]any{"name": c.Name(), "tier": c.Volatility(), "tierName": collect.TierName(c.Volatility()), "needsAdmin": c.NeedsAdmin()})
	}
	return out
}

// FicheHTML returns the printable sealing sheet of the last collection.
func (a *App) FicheHTML() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.outcome == nil {
		return ""
	}
	return a.outcome.FicheHTML
}

// RelaunchAdmin restarts Scellé elevated (UAC) and quits.
func (a *App) RelaunchAdmin() error {
	if err := winutil.RelaunchElevated(nil); err != nil {
		return err
	}
	runtime.Quit(a.ctx)
	return nil
}

// Quit closes the application.
func (a *App) Quit() { runtime.Quit(a.ctx) }
