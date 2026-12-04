//go:build !windows

package main

import (
	"fmt"
	"os"
)

// runGUI: the graphical interface is Windows-only; elsewhere Scellé is a
// command-line tool (scelle collect | verify).
func runGUI() {
	fmt.Fprintln(os.Stderr, "Scellé : interface graphique disponible sous Windows uniquement. Utiliser « scelle collect --out <dossier> … » (scelle help).")
	os.Exit(2)
}
