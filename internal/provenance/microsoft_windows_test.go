package provenance

import (
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyMicrosoft(t *testing.T) {
	// Unsigned (this test): refused.
	self, _ := os.Executable()
	if err := VerifyMicrosoft(self); err == nil {
		t.Error("an unsigned program passed as Microsoft's")
	}
	// Something Microsoft signs inside the file (not through a catalog), as
	// most PCs and the CI runners have it: Edge or WebView2.
	var ms []string
	for _, pat := range []string{`Microsoft\EdgeWebView\Application\*\msedgewebview2.exe`, `Microsoft\Edge\Application\msedge.exe`} {
		for _, base := range []string{os.Getenv("ProgramFiles(x86)"), os.Getenv("ProgramFiles")} {
			if m, _ := filepath.Glob(filepath.Join(base, pat)); len(m) > 0 {
				ms = append(ms, m...)
			}
		}
	}
	if len(ms) == 0 {
		t.Skip("no Edge or WebView2 here to check a Microsoft signature with")
	}
	if err := VerifyMicrosoft(ms[0]); err != nil {
		t.Errorf("%s: %v, want Microsoft's", ms[0], err)
	}
}
