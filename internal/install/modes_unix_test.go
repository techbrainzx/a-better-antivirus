//go:build linux || darwin

package install

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// underServiceUmask runs the test with the service's umask (077), the one
// `aba update apply` inherits.
func underServiceUmask(t *testing.T) {
	t.Helper()
	old := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(old) })
}

func perm(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// 2026-12-16: v0.12.3 Macs updated themselves to v0.13.0-beta.56 with the
// program root's alone (0700): `aba` refused everyone else and the app
// said the program was gone.
func TestCopyFileMakesAProgramEveryoneRunsUnderTheServiceUmask(t *testing.T) {
	underServiceUmask(t)
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "new"), filepath.Join(dir, "aba")
	if err := os.WriteFile(src, []byte("new program"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, old := range []bool{false, true} { // a first install, then over a 0700 copy
		if old {
			os.Chmod(dst, 0o700)
		}
		if err := CopyFile(src, dst); err != nil {
			t.Fatal(err)
		}
		if got := perm(t, dst); got != 0o755 {
			t.Errorf("installed over an old copy %v: mode %o, want 755", old, got)
		}
	}
}

// The same day's ABA.app: the bundle made under umask 077 was root's
// alone, and macOS called it "damaged or incomplete".
func TestPublicTreeGivesABundleTheInstallerModes(t *testing.T) {
	underServiceUmask(t)
	root := filepath.Join(t.TempDir(), "ABA.app")
	files := map[string]os.FileMode{
		"Contents/Info.plist":                   0o644,
		"Contents/Resources/aba.icns":           0o644,
		"Contents/MacOS/aba-app":                0o755,
		"Contents/_CodeSignature/CodeResources": 0o644,
	}
	for rel := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(rel), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if perm(t, filepath.Join(root, "Contents/MacOS/aba-app")) != 0o700 {
		t.Fatal("the umask isn't 077: the test proves nothing")
	}
	if err := publicTree(root, func(rel string) bool { return filepath.Dir(rel) == "Contents/MacOS" }); err != nil {
		t.Fatal(err)
	}
	for rel, want := range files {
		if got := perm(t, filepath.Join(root, rel)); got != want {
			t.Errorf("%s: mode %o, want %o", rel, got, want)
		}
	}
	for _, d := range []string{"", "Contents", "Contents/MacOS", "Contents/Resources", "Contents/_CodeSignature"} {
		if got := perm(t, filepath.Join(root, d)); got != 0o755 {
			t.Errorf("folder %q: mode %o, want 755", d, got)
		}
	}
}
