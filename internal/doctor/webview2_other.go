//go:build !windows

package doctor

// The app's window needs no WebView2 here.
func checkWebView2(admin bool, add func(l Level, name, detail, fix string)) {}

func fixWebView2() []string { return nil }
