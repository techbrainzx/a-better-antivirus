// Package untrusted is the folders a person marked untrusted: a place they
// download sketchy things to (a cracked game, a "free" tool). Whatever runs
// from one gets no benefit of the doubt (see classify's Untrusted and
// docs/untrusted-folders.md) and no internet unless the person allows it
// for that folder.
//
// This file is what every system shares: which folders can't be marked
// and why (Refuse), and whether a program, a script or a command line is
// from a marked folder (Matcher). How a path is resolved to where it
// really is (links, junctions, short names, a substituted drive) is the
// operating system's, in canon_<os>.go; which folders are refused, in
// places_<os>.go.
package untrusted

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// Why a folder can't be marked: a word the app translates (untr.why.*),
// with the sentence the CLI prints.
const (
	WhyMissing  = "missing"   // no such folder
	WhyNotDir   = "notFolder" // a file, not a folder
	WhyRoot     = "root"      // a whole drive (C:\, /)
	WhySystem   = "system"    // the operating system's own folders
	WhyPrograms = "programs"  // where all installed programs live (Program Files, /Applications itself)
	WhyABA      = "aba"       // ABA's own folders
	WhyHome     = "home"      // a person's whole profile or home folder, or what holds every app's data
	WhyAlready  = "already"   // marked already
	WhyRelative = "relative"  // not a full path
)

// Refusal is why a folder can't be marked.
type Refusal struct {
	Why  string // a Why* word
	Text string // in plain English, for the CLI
}

func (r *Refusal) Error() string { return r.Text }

var words = map[string]string{
	WhyMissing:  "there's no folder there",
	WhyNotDir:   "that's a file: only folders can be marked untrusted",
	WhyRoot:     "that's a whole drive: everything on it would count as untrusted, the system and your programs too",
	WhySystem:   "that's part of the operating system: marking it would stop the computer's own programs",
	WhyPrograms: "that's where all your installed programs live: mark the one program's own folder inside it instead",
	WhyABA:      "that's ABA's own folder",
	WhyHome:     "that holds all your files or every app's settings: mark the folder you download sketchy things to instead (Downloads is fine)",
	WhyAlready:  "it's marked untrusted already",
	WhyRelative: "give the folder's full path",
}

func refuse(why string) *Refusal { return &Refusal{Why: why, Text: words[why]} }

// Places are the folders that can't be marked: Whole ones can't be marked
// nor anything that holds them (a drive holds the Windows folder); Inside
// ones can't be marked nor anything in them. Each with its Why word.
type Places struct {
	Whole  []Place
	Inside []Place
}

// Place is one folder Places names.
type Place struct {
	Path string
	Why  string
}

// Check reports why dir (a folder's full path, resolved with Canonical
// where it exists) can't be marked; nil when it can. It doesn't look at
// the disk: Refuse does.
func (p Places) Check(dir string) *Refusal {
	if dir == "" || !filepath.IsAbs(dir) {
		return refuse(WhyRelative)
	}
	if isRoot(dir) {
		return refuse(WhyRoot)
	}
	// The place dir is, or is in, first: Program Files is refused as where
	// programs live, not as what holds ABA's own folder.
	for _, in := range p.Inside {
		if in.Path != "" && (paths.Same(dir, in.Path) || paths.Under(dir, in.Path)) {
			return refuse(in.Why)
		}
	}
	for _, w := range p.Whole {
		if w.Path != "" && paths.Same(dir, w.Path) {
			return refuse(w.Why)
		}
	}
	for _, in := range p.Inside {
		if in.Path != "" && paths.Under(in.Path, dir) {
			return refuse(in.Why)
		}
	}
	for _, w := range p.Whole {
		if w.Path != "" && paths.Under(w.Path, dir) {
			return refuse(w.Why)
		}
	}
	return nil
}

// isRoot: dir is a drive's (or a share's) top folder.
func isRoot(dir string) bool {
	c := filepath.Clean(dir)
	v := filepath.VolumeName(c)
	rest := strings.Trim(c[len(v):], `\/`)
	return rest == ""
}

// Refuse reports why the folder at dir can't be marked untrusted, looking
// at the disk (it must be a folder) and at where it really is; nil when it
// can. real is where it really is (Canonical), to keep with the mark.
func Refuse(dir string, cfg *config.Config) (real string, r *Refusal) {
	if dir == "" || !filepath.IsAbs(dir) {
		return "", refuse(WhyRelative)
	}
	dir = filepath.Clean(dir)
	st, err := os.Stat(dir)
	switch {
	case err != nil:
		return "", refuse(WhyMissing)
	case !st.IsDir():
		return "", refuse(WhyNotDir)
	}
	real = Canonical(dir)
	places := SystemPlaces()
	for _, d := range []string{dir, real} {
		if r := places.Check(d); r != nil {
			return real, r
		}
	}
	if cfg != nil {
		// (marked, or inside a marked folder: subfolders count already)
		for _, f := range cfg.Untrusted {
			for _, form := range f.Forms() {
				if paths.Same(dir, form) || paths.Same(real, form) || paths.Under(dir, form) || paths.Under(real, form) {
					return real, refuse(WhyAlready)
				}
			}
		}
	}
	return real, nil
}

// ErrNotMarked: the folder isn't on the list.
var ErrNotMarked = errors.New("that folder isn't marked untrusted")

// Find is the index of the marked folder dir names (as chosen, as it
// really is, or resolved now), -1 if none.
func Find(cfg *config.Config, dir string) int {
	if i := cfg.UntrustedIndex(filepath.Clean(dir)); i >= 0 {
		return i
	}
	return cfg.UntrustedIndex(Canonical(dir))
}

// Matcher tells whether a program, a script or a command line is from a
// marked folder. Safe for concurrent use; what it resolves is kept (a few
// thousand paths at most).
type Matcher struct {
	folders []config.UntrustedFolder
	mu      sync.Mutex
	canon   map[string]string
}

// NewMatcher matches against these folders (nil when there are none).
func NewMatcher(folders []config.UntrustedFolder) *Matcher {
	if len(folders) == 0 {
		return nil
	}
	fs := append([]config.UntrustedFolder(nil), folders...)
	for i := range fs {
		// (where it really is now, also when the mark doesn't say: a
		// link, a short name, /tmp for /private/tmp)
		if fs[i].Real == "" {
			if c := Canonical(fs[i].Path); c != filepath.Clean(fs[i].Path) {
				fs[i].Real = c
			}
		}
	}
	return &Matcher{folders: fs, canon: map[string]string{}}
}

// Folders are the marked folders.
func (m *Matcher) Folders() []config.UntrustedFolder {
	if m == nil {
		return nil
	}
	return m.folders
}

const keepCanon = 4096

// Of is the marked folder the file at p is in (subfolders count), going by
// its path as given and by where it really is.
func (m *Matcher) Of(p string) (config.UntrustedFolder, bool) {
	if m == nil || p == "" || !filepath.IsAbs(p) {
		return config.UntrustedFolder{}, false
	}
	if f, ok := m.under(p); ok {
		return f, true
	}
	m.mu.Lock()
	c, ok := m.canon[p]
	m.mu.Unlock()
	if !ok {
		c = Canonical(p)
		m.mu.Lock()
		if len(m.canon) >= keepCanon {
			m.canon = map[string]string{}
		}
		m.canon[p] = c
		m.mu.Unlock()
	}
	if c != p {
		return m.under(c)
	}
	return config.UntrustedFolder{}, false
}

func (m *Matcher) under(p string) (config.UntrustedFolder, bool) {
	for _, f := range m.folders {
		for _, form := range f.Forms() {
			if paths.Under(p, form) {
				return f, true
			}
		}
	}
	return config.UntrustedFolder{}, false
}

// Command is the marked folder a command line runs something from: a
// script or library a launcher or script host is told to run (python x.py,
// rundll32 x.dll,Entry, java -jar x.jar, msiexec /i x.msi, bash x.sh),
// going by each full path in it (up to a dozen). Only a launcher's, and
// only code: curl saving a file into the folder, Notepad opening a readme
// from it, cmd /c type x.txt run nothing from it.
func (m *Matcher) Command(cmd string) (config.UntrustedFolder, string, bool) {
	if m == nil || cmd == "" {
		return config.UntrustedFolder{}, "", false
	}
	args := Args(cmd)
	first := launcherAt(args)
	if first < 0 {
		return config.UntrustedFolder{}, "", false
	}
	for i := first + 1; i < len(args); i++ {
		if i >= 12 {
			break
		}
		a := trimArg(args[i])
		if f, ok := m.Of(a); ok && runnable(a) {
			return f, a, true
		}
		// (a path with spaces on a command line without quotes, as Linux's
		// /proc joins it: "python3 /home/sam/Cracked games/x.py": the
		// next few pieces joined, by the path as written)
		if !filepath.IsAbs(a) {
			continue
		}
		for j := i + 1; j < len(args) && j < i+6; j++ {
			p := trimArg(strings.Join(args[i:j+1], " "))
			if f, ok := m.under(p); ok && runnable(p) {
				return f, p, true
			}
		}
	}
	return config.UntrustedFolder{}, "", false
}

// launcherAt is the index of the last piece of the program's path when
// the command line's program is a launcher or script host (its path may
// be split at spaces, without quotes), -1 when it isn't one.
func launcherAt(args []string) int {
	for k := 0; k < len(args) && k < 6; k++ {
		if Launcher(strings.Join(args[:k+1], " ")) {
			return k
		}
	}
	return -1
}

// Launcher reports whether the program at path runs code it's told to
// (an interpreter, a script host, a loader).
func Launcher(path string) bool {
	n := strings.ToLower(filepath.Base(strings.Trim(path, `"'`)))
	if i := strings.LastIndexByte(n, '\\'); i >= 0 {
		n = n[i+1:]
	}
	n = strings.TrimSuffix(n, ".exe")
	n = strings.TrimRight(n, "0123456789.-") // python3.12, node22
	return launchers[n]
}

var launchers = map[string]bool{
	"python": true, "pythonw": true, "py": true, "pyw": true, "node": true, "nodejs": true, "deno": true, "bun": true,
	"java": true, "javaw": true, "powershell": true, "pwsh": true, "cmd": true, "wscript": true, "cscript": true,
	"mshta": true, "rundll": true, "regsvr": true, "msiexec": true, "sh": true, "bash": true, "zsh": true, "dash": true,
	"ksh": true, "fish": true, "ruby": true, "perl": true, "php": true, "lua": true, "osascript": true, "tclsh": true,
	"wish": true, "electron": true, "dotnet": true, "mono": true, "installutil": true, "msbuild": true, "regasm": true,
	"regsvcs": true, "cmstp": true, "wmic": true, "forfiles": true, "pcalua": true,
}

// runnable: a file a launcher runs as code (a script, a library, a
// package, an app folder; on macOS and Linux a script without an
// extension too), not a document or a download.
func runnable(p string) bool {
	ext := strings.ToLower(filepath.Ext(p))
	if codeExt[ext] {
		return true
	}
	if ext == "" && filepath.Separator == '/' {
		return true
	}
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

var codeExt = map[string]bool{
	".py": true, ".pyw": true, ".pyc": true, ".pyz": true, ".js": true, ".mjs": true, ".cjs": true, ".ts": true,
	".jar": true, ".class": true, ".ps1": true, ".psm1": true, ".psd1": true, ".bat": true, ".cmd": true, ".vbs": true,
	".vbe": true, ".jse": true, ".wsf": true, ".wsh": true, ".hta": true, ".dll": true, ".ocx": true, ".cpl": true,
	".msi": true, ".msp": true, ".sh": true, ".bash": true, ".zsh": true, ".command": true, ".rb": true, ".pl": true,
	".php": true, ".lua": true, ".scpt": true, ".applescript": true, ".tcl": true, ".asar": true, ".exe": true,
	".so": true, ".dylib": true, ".xml": true, ".csproj": true, ".inf": true, ".sct": true, ".app": true,
}

// trimArg takes what's around a path in an argument away: rundll32's
// ",Entry", a "/i:" or "--file=" before it.
func trimArg(a string) string {
	if i := strings.IndexByte(a, '='); i > 0 && i < len(a)-1 && strings.HasPrefix(a, "-") {
		a = a[i+1:]
	}
	if len(a) > 3 && a[0] == '/' && a[2] == ':' && filepath.Separator == '\\' {
		a = a[3:]
	}
	if i := strings.LastIndexByte(a, ','); i > 0 && filepath.Separator == '\\' {
		if !strings.ContainsAny(a[i:], `\/`) {
			a = a[:i]
		}
	}
	return strings.Trim(a, `"'`)
}

// Args splits a command line into its arguments: in double quotes or by
// spaces (backslashes stay as they are: Windows paths).
func Args(cmd string) []string {
	var out []string
	var b strings.Builder
	in, has := false, false
	for _, r := range cmd {
		switch {
		case r == '"':
			in, has = !in, true
		case (r == ' ' || r == '\t') && !in:
			if has {
				out = append(out, b.String())
				b.Reset()
				has = false
			}
		default:
			b.WriteRune(r)
			has = true
		}
	}
	if has {
		out = append(out, b.String())
	}
	return out
}
