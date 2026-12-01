// Scellé — live triage collector for Windows: collect, hash, seal.
// Without arguments it starts the Wails GUI; with arguments it runs the CLI.
package main

import (
	"os"

	_ "github.com/maxb1906/scelle/internal/collect/all"
	"github.com/maxb1906/scelle/internal/winutil"
	"github.com/maxb1906/socle/v2/suite"
)

func main() {
	// Suite mode (Géomètre console): never a window nor a console attach;
	// events go to the inherited handles.
	if suite.IsSuiteCommand(os.Args[1:]) {
		os.Exit(suite.Main(os.Args[2:], suiteTool{}, os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && !isWailsDevArg(os.Args[1]) {
		winutil.AttachParentConsole()
		os.Exit(runCLI(os.Args[1:]))
	}
	runGUI()
}

// isWailsDevArg ignores flags injected by `wails dev`.
func isWailsDevArg(a string) bool {
	return len(a) > 0 && a[0] == '-' && (a == "-assetdir" || a == "-frontenddevserverurl" || a == "-devserver" || a == "-loglevel")
}
