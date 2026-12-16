package paths

import (
	"path/filepath"
	"testing"
)

// ABA's own is its programs, never what's in its data folder: a program "Not
// mine" moved into quarantine keeps running from there (the blocklist and
// "Not mine" must still end it), and nothing there is ABA's to run.
func TestOwnPathNeverDataFolder(t *testing.T) {
	for _, p := range []string{
		filepath.Join(HeldFilesDir(), "a09e2f0acdce", "a09e2f0acdce.quarantined"),
		HeldFilesDir(),
		filepath.Join(DataDir(), "undo-mount", "snap", "Users", "me", "Downloads", "stealer"),
		filepath.Join(DataDir(), "x"),
		DataDir(),
		filepath.Join(filepath.Dir(InstallDir()), "beside", "x"),
	} {
		if OwnPath(p, "") {
			t.Errorf("OwnPath(%q) = true: it would be spared as ABA's own", p)
		}
	}
	for _, p := range []string{InstalledCLI(), InstalledService(), InstalledApp(), "/some/where/aba-self"} {
		if !OwnPath(p, "/some/where/aba-self") {
			t.Errorf("OwnPath(%q) = false, want ABA's own", p)
		}
	}
}
