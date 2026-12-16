package classify

import (
	"path/filepath"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// A typed copy is only let go on with the system's own tools (engine's
// typedtwice.go): Microsoft's, in System32 or SysWOW64.
func TestSystemToolWindows(t *testing.T) {
	w := DefaultEnv().WinDir
	ms := provenance.Result{Valid: true, Signer: "Microsoft Windows"}
	for _, c := range []struct {
		image string
		sig   provenance.Result
		want  bool
	}{
		{filepath.Join(w, "System32", "Robocopy.exe"), ms, true},
		{filepath.Join(w, "SysWOW64", "xcopy.exe"), ms, true},
		{filepath.Join(w, "System32", "x", "Robocopy.exe"), ms, false},
		{`C:\Users\a\Downloads\robocopy.exe`, ms, false},
		{filepath.Join(w, "System32", "Robocopy.exe"), provenance.Result{}, false},
		{filepath.Join(w, "System32", "Robocopy.exe"), provenance.Result{Valid: true, Signer: "Someone Else"}, false},
	} {
		if got := SystemTool(c.image, c.sig); got != c.want {
			t.Errorf("SystemTool(%s, %+v) = %v", c.image, c.sig, got)
		}
	}
}
