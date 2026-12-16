//go:build !windows

package engine

// programFilesRoots: no WebView2 here (ownwebview.go).
func programFilesRoots() []string { return nil }

// abaWebViewData: no WebView2 here.
func abaWebViewData(string) bool { return false }
