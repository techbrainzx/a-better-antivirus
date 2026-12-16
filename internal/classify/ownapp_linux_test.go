package classify

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// OwnApp on Linux: a package's program that one of the system's own desktop
// entries starts (final test phase, Fedora: VS Code opened with `code`
// typed in Konsole was counted with the terminals' commands).
func TestAnAppByTheSystemsDesktopEntry(t *testing.T) {
	root := t.TempDir()
	world(t, map[uint32]proc{})
	view.RootOnly = func(p string) bool { return strings.HasPrefix(p, root) }
	entries, bin := filepath.Join(root, "applications"), filepath.Join(root, "bin")
	oldE, oldL := appEntryDirs, launcherDirs
	appEntryDirs, launcherDirs = []string{entries}, []string{bin}
	t.Cleanup(func() { appEntryDirs, launcherDirs = oldE, oldL; appLaunchers.progs = nil })
	file := func(p, body string) string {
		p = filepath.Join(root, p)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	code := file("share/code/code", "\x7fELF")
	firefox := file("lib64/firefox/firefox", "\x7fELF")
	file("bin/firefox", "#!/bin/sh\nexec "+firefox+" \"$@\"\n")
	other := file("lib64/other/other", "\x7fELF")
	file("bin/other", "#!/bin/sh\nexec "+other+"\n")
	htop := file("bin/htop", "\x7fELF")
	git := file("bin/git", "\x7fELF")
	python := file("bin/python3", "\x7fELF")
	tool := file("bin/sqlite3", "\x7fELF")
	file("applications/code.desktop", "[Desktop Entry]\nName=Visual Studio Code\nExec="+code+" %F\nType=Application\n")
	file("applications/firefox.desktop", "[Desktop Entry]\nExec=firefox %u\nType=Application\n")
	file("applications/other.desktop", "[Desktop Entry]\nExec=other\nType=Application\n")
	file("applications/htop.desktop", "[Desktop Entry]\nExec=htop\nTerminal=true\nType=Application\n")
	file("applications/git-gui.desktop", "[Desktop Entry]\nExec=git gui\nType=Application\n")
	file("applications/python.desktop", "[Desktop Entry]\nExec="+python+"\nType=Application\n")
	pkg := map[string]string{code: "code", firefox: "firefox", filepath.Join(bin, "firefox"): "firefox", other: "other",
		filepath.Join(bin, "other"): "other-launcher", htop: "htop", git: "git-core", python: "python3", tool: "sqlite"}
	c := &Classifier{Verify: func(p string) provenance.Result {
		if s, ok := pkg[p]; ok {
			return provenance.Result{Signed: true, Valid: true, Signer: s}
		}
		return provenance.Result{}
	}}
	sig := func(p string) provenance.Result { return c.Verify(p) }
	for _, tc := range []struct {
		name  string
		image string
		sig   provenance.Result
		want  bool
	}{
		{"VS Code, its entry names it", code, sig(code), true},
		{"Firefox, its entry names the package's launcher script", firefox, sig(firefox), true},
		{"a program whose entry's launcher is another package's", other, sig(other), false},
		{"a terminal program (Terminal=true)", htop, sig(htop), false},
		{"a tool an entry hands a subcommand (git gui)", git, sig(git), false},
		{"an interpreter, even with an entry", python, sig(python), false},
		{"a package's program with no entry (a command-line tool)", tool, sig(tool), false},
		{"VS Code's file, nobody vouching for it", code, provenance.Result{}, false},
	} {
		appLaunchers.progs = nil
		if got := c.OwnApp(tc.image, tc.sig); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	view.RootOnly = func(string) bool { return false }
	appLaunchers.progs = nil
	if c.OwnApp(code, sig(code)) {
		t.Error("a copy in a folder you can write to: taken for the app")
	}
}
