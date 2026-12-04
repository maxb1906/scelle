//go:build windows

package main

import (
	"embed"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"

	"github.com/maxb1906/scelle/internal/winutil"
)

//go:embed all:frontend/dist
var assets embed.FS

// webviewDataDir picks where WebView2 may write its profile: never the
// system volume of the analysed machine (default would be %APPDATA%).
func webviewDataDir() (string, bool) {
	if d := os.Getenv("SCELLE_WEBVIEW_DIR"); d != "" {
		return d, true
	}
	exe, _ := os.Executable()
	dir := filepath.Dir(exe)
	if sys, _ := winutil.OnSystemVolume(dir); !sys {
		return filepath.Join(dir, "scelle-webview"), true
	}
	for _, kind := range []string{"removable", "fixed", "network"} {
		for _, d := range winutil.Drives() {
			if !d.System && d.Type == kind {
				return filepath.Join(d.Root, "scelle-webview"), true
			}
		}
	}
	return filepath.Join(dir, "scelle-webview"), false
}

func runGUI() {
	if v := webview2Version(); v == "" {
		winutil.MessageBox("Scellé", "Le runtime WebView2 est absent de cette machine (fréquent sur Windows Server).\n\n"+
			"Utiliser le mode ligne de commande, par exemple :\n  scelle.exe collect --out E:\\ --case 2026-042\n\n"+
			"Scellé ne télécharge rien.", false)
		return
	}
	dataDir, safe := webviewDataDir()
	if !safe {
		if !winutil.MessageBox("Scellé — attention",
			"Aucun support externe n'a été trouvé : l'interface graphique écrirait ses données WebView2 sur le volume système ("+dataDir+").\n\n"+
				"Il est préférable de lancer Scellé depuis une clé USB, ou d'utiliser la ligne de commande.\n\nContinuer quand même ?", true) {
			return
		}
	}
	// One sub-folder per process: an elevated relaunch must not share or delete
	// the profile of the instance it replaces.
	base := dataDir
	dataDir = filepath.Join(base, strconv.Itoa(os.Getpid()))
	app := NewApp(dataDir)
	err := wails.Run(&options.App{
		Title:            "Scellé",
		Width:            1120,
		Height:           800,
		MinWidth:         940,
		MinHeight:        660,
		AssetServer:      &assetserver.Options{Assets: assets},
		BackgroundColour: &options.RGBA{R: 246, G: 247, B: 249, A: 255},
		OnStartup:        app.startup,
		Bind:             []interface{}{app},
		Windows: &windows.Options{
			WebviewUserDataPath: dataDir,
			// No telemetry, no online checks: the page is local only.
			WebviewGpuIsDisabled: false,
		},
	})
	if err != nil {
		winutil.MessageBox("Scellé", "Erreur de l'interface : "+err.Error(), false)
	}
	// Best effort: remove the WebView2 profile from the external media.
	for i := 0; i < 10; i++ {
		if os.RemoveAll(dataDir) == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	os.Remove(base) // only if empty

}
