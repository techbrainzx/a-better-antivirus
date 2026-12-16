package provenance

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ProductName reads the product name a program's version information gives
// (what, with the signature, tells VS Code's Code.exe from Microsoft's other
// programs renamed so: see the classify package).
func TestProductName(t *testing.T) {
	notepad := filepath.Join(os.Getenv("SystemRoot"), "System32", "notepad.exe")
	if p := ProductName(notepad); !strings.Contains(p, "Windows") {
		t.Errorf("notepad.exe: %q", p)
	}
	if p := ProductName(filepath.Join(t.TempDir(), "missing.exe")); p != "" {
		t.Errorf("a missing file: %q", p)
	}
	self, _ := os.Executable()
	if p := ProductName(self); p != "" {
		t.Errorf("a Go test binary has no version information: %q", p)
	}
}
