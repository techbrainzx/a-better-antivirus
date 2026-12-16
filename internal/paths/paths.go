// Package paths centralises every on-disk location and name ABA uses.
//
// The installed footprint deliberately uses neutral names ("File Access Monitor")
// so that a stealer enumerating services or Program Files does not immediately
// spot a honeypot tool and skip its file-grabbing stage. This is low-profile,
// not hidden: everything is documented and visible to an administrator.
//
// Where things live, and how the operating system compares file names, is in
// paths_<os>.go: InstallDir, DataDir, the program file names, Long, FileID and
// whether names are compared ignoring case.
package paths

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
)

const (
	ProductName = "ABA"

	ServiceName        = "FileAccessMonitor"
	ServiceDisplayName = "File Access Monitor"
	// Anything running as you can read a service's description. It used to say
	// "watches decoy files": no need to tell a stealer what this is in so many words.
	ServiceDescription = "Monitors file access and reports unusual activity."
)

func InstalledCLI() string     { return filepath.Join(InstallDir(), CLIExe) }
func InstalledService() string { return filepath.Join(InstallDir(), ServiceExe) }

// InstalledApp is the desktop app's program, when it's installed: next to
// the CLI, in the admin-only install folder (Windows, Linux), or inside
// /Applications/ABA.app (macOS; paths_<os>.go).
func InstalledApp() string { return installedApp() }

func ConfigFile() string  { return filepath.Join(DataDir(), "config.json") }
func StateFile() string   { return filepath.Join(DataDir(), "state.json") }
func SecretsFile() string { return filepath.Join(DataDir(), "secrets.json") } // admin-only, and encrypted where the OS offers it
func AlertsDir() string   { return filepath.Join(DataDir(), "alerts") }

func LogFile() string { return filepath.Join(DataDir(), "service.log") }

func HeldFilesDir() string { return filepath.Join(DataDir(), "quarantine") }

// OwnPath reports whether path is one of ABA's own programs: the running
// program (self), what's in its install folder (admin-only: Program Files,
// the app bundle, /usr/local/lib/…) or the installed app. Never its data
// folder: ABA runs nothing from there, and what is in it isn't ABA's (a
// program "Not mine" put in quarantine, still running from it after the
// move; files from a mounted snapshot), so a program there
// gets no gentler treatment.
func OwnPath(path, self string) bool {
	if self != "" && Same(self, path) {
		return true
	}
	if d := InstallDir(); d != "" && (Same(d, path) || Under(path, d)) {
		return true
	}
	return Same(path, InstalledApp())
}
func TestFile() string { return filepath.Join(DataDir(), "pending-test.json") }

// ToolboxPrintsFile is the fingerprint of each toolbox container's tool
// the first time it was seen typed there (config.ToolboxPrint).
func ToolboxPrintsFile() string { return filepath.Join(DataDir(), "toolbox-prints.json") }

// ClipboardTestFile locates an old test record for uninstall.

func ClipboardTestFile() string { return filepath.Join(DataDir(), "clipboard-test.json") }

func AppDir() string { return filepath.Join(DataDir(), "app") }

// AppShownFile is where the app, started by the service for alert id in a
// session, says it showed its window (or handed the alert to the copy
// already open there). Until it does, the service has the popup ready.
func AppShownFile(session uint32, id string) string {
	return filepath.Join(AppDir(), fmt.Sprintf("shown-%d-%s", session, id))
}

func AppWelcomedFile() string { return filepath.Join(AppDir(), "welcomed") }

func WelcomeFile() string { return filepath.Join(DataDir(), "welcome-tour.json") }

func ChangeLogFile() string { return filepath.Join(DataDir(), "whats-new.json") }

// PageMarksFile keeps what the app's pages remember the person saw or
// reviewed (config.PageMarks: "ABA was stopped" seen up to, Home's and
// Startup's reviews). In the admin-only data folder, not the page's own
// storage: nothing running as the person can hide a stop or a change from
// them by writing it.
func PageMarksFile() string { return filepath.Join(DataDir(), "page-marks.json") }

// ToastAppID is the name Windows shows ABA's notifications under (with its
// icon): registered by the install (package install), used by package
// notify.
const ToastAppID = "ABA.ABetterAntivirus"

// PublicDir is the one corner of the data folder anyone may read.
func PublicDir() string        { return filepath.Join(DataDir(), "public") }
func PublicStatusFile() string { return filepath.Join(PublicDir(), "status.json") }

// Clean normalises a path for comparison (ignoring case where the operating
// system does).
func Clean(p string) string {
	p = filepath.Clean(p)
	if foldCase {
		p = strings.ToLower(p)
	}
	return p
}

// Same reports whether two paths refer to the same location.
func Same(a, b string) bool { return Clean(a) == Clean(b) }

// Under reports whether p is inside dir.
func Under(p, dir string) bool {
	if dir == "" {
		return false
	}
	p, dir = Clean(p), Clean(dir)
	if !strings.HasSuffix(dir, string(filepath.Separator)) {
		dir += string(filepath.Separator)
	}
	return strings.HasPrefix(p, dir)
}

// Plain is p in the form ABA's own folders are in, for telling where it
// is (in Downloads? in a temporary folder?): on Windows, a path that names
// the same file another way is made the one plain form. \\?\C:\…,
// \\.\C:\…, this computer's own C$ share (\\localhost\C$\…), a trailing
// dot or space on a folder's name (Windows drops them), an 8.3 short name
// (DOWNLO~1). On macOS, the data volume's own name for a folder the
// system volume links to (/System/Volumes/Data/Users/… is /Users/…). On
// Linux, the folder a link above the people's homes leads to (/home is a
// link to /var/home on Fedora Silverblue, Kinoite, Bazzite: see
// SetRootLinks). Compare two paths by both their Plain forms.
func Plain(p string) string {
	switch runtime.GOOS {
	case "windows":
		host, _ := os.Hostname()
		return Long(PlainWindows(p, host))
	case "darwin":
		return PlainDarwin(p)
	case "linux":
		if l := rootLinks.Load(); l != nil {
			return PlainLinked(p, *l)
		}
	}
	return p
}

// RootLink is a folder that is a symbolic link to another (Target, the
// link resolved), so one file has two names.
type RootLink struct{ Link, Target string }

var rootLinks atomic.Pointer[[]RootLink]

// SetRootLinks says which folders above the people's homes are links
// (Linux: RootLinksOf, looked at once as the service starts and again
// when the list of accounts changes, never per event), for Plain.
func SetRootLinks(l []RootLink) { rootLinks.Store(&l) }

// PlainLinked is Plain on Linux: p through the link it is under (the
// longest), by the name the link leads to. Pure.
func PlainLinked(p string, links []RootLink) string {
	best := -1
	for i, l := range links {
		if (p == l.Link || strings.HasPrefix(p, l.Link+"/")) && (best < 0 || len(l.Link) > len(links[best].Link)) {
			best = i
		}
	}
	if best < 0 {
		return p
	}
	return links[best].Target + p[len(links[best].Link):]
}

// RootLinksOf is which of dirs are symbolic links, and where to.
func RootLinksOf(dirs []string) []RootLink {
	var out []RootLink
	seen := map[string]bool{}
	for _, d := range dirs {
		if d == "" || !filepath.IsAbs(d) {
			continue
		}
		d = filepath.Clean(d)
		if seen[d] || d == "/" {
			continue
		}
		seen[d] = true
		if fi, err := os.Lstat(d); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			continue
		}
		if t, err := filepath.EvalSymlinks(d); err == nil && t != d && filepath.IsAbs(t) {
			out = append(out, RootLink{Link: d, Target: t})
		}
	}
	return out
}

// HomeRoots is where the people's homes are, from the list of accounts
// (/etc/passwd's text): /home, and each home of an account a person signs
// in to (UID 1000 or more) and the folder above it, for RootLinksOf.
// The text is Linux's, so its paths are read by Linux's rules (slashes)
// whatever system runs this.
func HomeRoots(passwd string) []string {
	out := []string{"/home"}
	for _, line := range strings.Split(passwd, "\n") {
		f := strings.Split(line, ":")
		if len(f) < 7 {
			continue
		}
		uid, home := f[2], f[5]
		if len(uid) < 4 || strings.Trim(uid, "0123456789") != "" || uid == "65534" || !path.IsAbs(home) {
			continue // (system accounts, nobody)
		}
		home = path.Clean(home)
		out = append(out, path.Dir(home), home)
	}
	return out
}

// PlainDarwin is Plain on macOS: the folders macOS links from the system
// volume to the data volume (firmlinks), by their usual name. Pure.
func PlainDarwin(p string) string {
	const data = "/System/Volumes/Data"
	if len(p) <= len(data) || !strings.EqualFold(p[:len(data)], data) || p[len(data)] != '/' {
		return p
	}
	rest := p[len(data):]
	for _, d := range []string{"/Users/", "/Applications/", "/Library/", "/private/", "/opt/", "/usr/local/", "/Volumes/"} {
		if len(rest) >= len(d) && strings.EqualFold(rest[:len(d)], d) {
			return rest
		}
	}
	return p
}

// PlainWindows is Plain's string part, this computer being called host.
// Pure: tested on every system.
func PlainWindows(p, host string) string {
	verbatim := false // (\\?\ paths are taken as they are: no dots dropped)
	switch {
	case len(p) > 8 && strings.EqualFold(p[:8], `\\?\UNC\`):
		p, verbatim = `\\`+p[8:], true
	case strings.HasPrefix(p, `\\?\`) || strings.HasPrefix(p, `\\.\`):
		if r := p[4:]; len(r) >= 3 && r[1] == ':' && r[2] == '\\' {
			p, verbatim = r, strings.HasPrefix(p, `\\?\`)
		}
	}
	if strings.HasPrefix(p, `\\`) {
		if h, rest, ok := strings.Cut(p[2:], `\`); ok && thisComputer(h, host) {
			share, tail, _ := strings.Cut(rest, `\`)
			if len(share) == 2 && share[1] == '$' && ('a' <= share[0]|0x20 && share[0]|0x20 <= 'z') {
				p = share[:1] + `:\` + tail
			}
		}
	}
	if verbatim || len(p) < 3 || p[1] != ':' {
		return p
	}
	parts := strings.Split(p, `\`)
	for i, s := range parts {
		if i > 0 && s != "." && s != ".." {
			parts[i] = strings.TrimRight(s, ". ")
		}
	}
	return strings.Join(parts, `\`)
}

// thisComputer: a UNC host name for the computer itself (host: its name).
func thisComputer(h, host string) bool {
	h = strings.ToLower(strings.Trim(h, "[]"))
	return h == "localhost" || h == "." || h == "::1" || strings.HasPrefix(h, "127.") || (host != "" && strings.EqualFold(h, host))
}

// Key is the canonical form used to look paths up in maps.
func Key(p string) string { return Clean(Long(p)) }

// FoldsCase reports whether this operating system's file names ignore case
// (so a command line naming them does too).
func FoldsCase() bool { return foldCase }

// WinName reports what's wrong with name as one part of a Windows path ABA
// makes or changes as administrator: empty, "." or "..", a character Windows
// doesn't allow (":" would name an alternate data stream), a trailing dot or
// space (Windows drops them, so the name isn't what it looks like), or a
// device's name (NUL, COM1, CON.txt…, which Windows opens as the device).
// Pure: tested on every system.
func WinName(name string) error {
	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("the path has an empty or odd part (%q)", name)
	}
	if len(name) > 255 {
		return fmt.Errorf("%q is too long for a file name", name)
	}
	for _, r := range name {
		if r < 0x20 || strings.ContainsRune(`<>:"/\|?*`, r) {
			return fmt.Errorf("%q has a character a file name can't have", name)
		}
	}
	if strings.TrimRight(name, ". ") != name {
		return fmt.Errorf("%q ends in a dot or a space", name)
	}
	base := name
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	base = strings.ToUpper(strings.TrimRight(base, " "))
	switch base {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$":
		return fmt.Errorf("%q is the name of a device on Windows", name)
	}
	if len(base) >= 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) {
		if n := base[3:]; n == "¹" || n == "²" || n == "³" || (len(n) == 1 && n[0] >= '0' && n[0] <= '9') {
			return fmt.Errorf("%q is the name of a device on Windows", name)
		}
	}
	return nil
}

// errNotRegular: OpenRegular found something other than an ordinary file.
var errNotRegular = errors.New("not an ordinary file")

// InRecycleBin reports whether p is in a Windows drive's Recycle Bin
// (C:\$Recycle.Bin\…).
func InRecycleBin(p string) bool {
	return len(p) > 3 && p[1] == ':' && strings.HasPrefix(strings.ToLower(p[2:]), `\$recycle.bin\`)
}
