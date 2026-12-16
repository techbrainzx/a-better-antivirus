package classify

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// appEntryDirs hold the system's own desktop entries: folders only root
// can write to (not ~/.local/share/applications: anything running as you
// can put an entry there). launcherDirs are where an entry's bare program
// name is looked up (the system's, not your PATH). Vars: tests.
var (
	appEntryDirs = []string{"/usr/share/applications", "/usr/local/share/applications",
		"/var/lib/flatpak/exports/share/applications", "/var/lib/snapd/desktop/applications"}
	launcherDirs = []string{"/usr/bin", "/bin", "/usr/local/bin", "/usr/sbin", "/sbin"}
)

// appLaunchers: the programs the system's desktop entries start, resolved
// (links followed), kept until one of appEntryDirs changes.
var appLaunchers struct {
	mu    sync.Mutex
	stamp string
	progs map[string]bool
}

// ownApp: see OwnApp. A program a package installed (only root can change
// it) that one of the system's desktop entries starts, not in a terminal:
// the entry's program itself, or a launcher script from the same package
// (Fedora's /usr/bin/firefox starts /usr/lib64/firefox/firefox).
func (c *Classifier) ownApp(image string, sig provenance.Result) bool {
	if c.UserWritable(image) {
		return false
	}
	real := resolved(image)
	for p := range desktopLaunchers() {
		if p == real {
			return true
		}
		if c.Verify == nil || filepath.Dir(p) == filepath.Dir(real) || c.UserWritable(p) || !textFile(p) {
			continue
		}
		if v := c.Verify(p); v.Valid && v.Signer == sig.Signer {
			return true
		}
	}
	return false
}

func resolved(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return filepath.Clean(p)
}

// textFile: p starts like a script (#!), not a program.
func textFile(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	b := make([]byte, 2)
	n, _ := f.Read(b)
	return n == 2 && string(b) == "#!"
}

// desktopLaunchers is appLaunchers, brought up to date.
func desktopLaunchers() map[string]bool {
	var stamp strings.Builder
	for _, d := range appEntryDirs {
		if fi, err := os.Stat(d); err == nil {
			stamp.WriteString(d + "@" + fi.ModTime().Format(time.RFC3339Nano) + ";")
		}
	}
	appLaunchers.mu.Lock()
	defer appLaunchers.mu.Unlock()
	if appLaunchers.progs != nil && appLaunchers.stamp == stamp.String() {
		return appLaunchers.progs
	}
	progs := map[string]bool{}
	for _, d := range appEntryDirs {
		files, _ := filepath.Glob(filepath.Join(d, "*.desktop"))
		for _, f := range files {
			if p := entryProgram(f); p != "" {
				if r := resolved(p); filepath.Base(r) != "snap" {
					progs[r] = true // (not snap's own program, which a snap's entry names: that's every snap's)
				}
			}
		}
	}
	appLaunchers.stamp, appLaunchers.progs = stamp.String(), progs
	return progs
}

// entryProgram is the program the desktop entry file f starts, as a full
// path ("" when it's no app's: not an application, run in a terminal, or a
// program handed a subcommand, as `git gui` is).
func entryProgram(f string) string {
	fh, err := os.Open(f)
	if err != nil {
		return ""
	}
	defer fh.Close()
	in, exec, app := false, "", false
	sc := bufio.NewScanner(fh)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "[") {
			in = line == "[Desktop Entry]"
			continue
		}
		if !in {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "Exec":
			exec = strings.TrimSpace(v)
		case "Type":
			app = strings.TrimSpace(v) == "Application"
		case "Terminal":
			if strings.EqualFold(strings.TrimSpace(v), "true") {
				return ""
			}
		}
	}
	if !app || exec == "" {
		return ""
	}
	words := strings.Fields(exec)
	for len(words) > 0 && (words[0] == "env" || words[0] == "/usr/bin/env" || strings.Contains(words[0], "=") && !strings.HasPrefix(words[0], "/")) {
		words = words[1:]
	}
	if len(words) == 0 {
		return ""
	}
	for _, w := range words[1:] {
		if !strings.HasPrefix(w, "%") && !strings.HasPrefix(w, "-") {
			return "" // (a subcommand or a file it's handed: not the app itself)
		}
	}
	prog := strings.Trim(words[0], `"'`)
	if filepath.IsAbs(prog) {
		return prog
	}
	if strings.Contains(prog, "/") {
		return ""
	}
	for _, d := range launcherDirs {
		if p := filepath.Join(d, prog); fileExists(p) {
			return p
		}
	}
	return ""
}

func fileExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir()
}
