package cli

import (
	"os"
	"path/filepath"
	"testing"
)

// `sudo aba install` after a newer package ran ABA's installed copy and set
// the older version up again (Linux night 2026-12-10, Ubuntu and Fedora).
// The installed copy hands over to the package's program only when that one
// is newer, root's alone, and the one running is the installed copy.
func TestInstallHandsOverToANewerPackage(t *testing.T) {
	dir := t.TempDir()
	inst := filepath.Join(dir, "usr/local/lib/file-access-monitor")
	os.MkdirAll(inst, 0o755)
	self := filepath.Join(inst, "aba")
	os.WriteFile(self, []byte("ELF"), 0o755)
	link := filepath.Join(dir, "usr/local/sbin/aba")
	os.MkdirAll(filepath.Dir(link), 0o755)
	os.Symlink(self, link)
	pkg := filepath.Join(dir, "usr/bin/aba")
	os.MkdirAll(filepath.Dir(pkg), 0o755)
	os.WriteFile(pkg, []byte("ELF"), 0o755)

	pkgVersion, root := "", true
	oldV, oldR := packagedVersion, rootsAlone
	packagedVersion = func(string) string { return pkgVersion }
	rootsAlone = func(os.FileInfo) bool { return root }
	t.Cleanup(func() { packagedVersion, rootsAlone = oldV, oldR })

	for _, c := range []struct {
		why            string
		self, pkgV, me string
		root           bool
		want           string
	}{
		{"newer package, run through the link on the PATH", link, "v0.14.84", "v0.14.80", true, pkg},
		{"newer package, the installed copy itself", self, "v0.14.84", "v0.14.80", true, pkg},
		{"the package is older (aba update put a newer one in place)", link, "v0.14.70", "v0.14.80", true, ""},
		{"the same version", link, "v0.14.80", "v0.14.80", true, ""},
		{"the package's own copy runs", pkg, "v0.14.84", "v0.14.80", true, ""},
		{"a program someone else could change", link, "v0.14.84", "v0.14.80", false, ""},
		{"a package that can't say its version", link, "", "v0.14.80", true, ""},
		{"a dev build running", link, "v0.14.84", "dev", true, ""},
	} {
		pkgVersion, root = c.pkgV, c.root
		if got := handoverTo(c.self, inst, pkg, c.me); got != c.want {
			t.Errorf("%s: %q, want %q", c.why, got, c.want)
		}
	}
	if got := handoverTo(link, inst, filepath.Join(dir, "nope"), "v0.14.80"); got != "" {
		t.Errorf("no package: %q", got)
	}
}
