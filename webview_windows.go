//go:build windows

package main

import "github.com/wailsapp/go-webview2/webviewloader"

// webview2Version returns the installed WebView2 runtime version ("" if absent).
// It only reads the local installation; it never downloads anything.
func webview2Version() string {
	v, err := webviewloader.GetAvailableCoreWebView2BrowserVersionString("")
	if err != nil {
		return ""
	}
	return v
}
