package classify

// Flatpak apps installed for one person only (flatpak install --user). Their
// files sit in that person's own folder (~/.local/share/flatpak), where
// anything running as them can change them: ABA can't tell the app from a
// changed copy of it, so a read of a bait by one is still frozen, and
// critical. The card says what it is, never "typical of stealers", and what
// to do if it's theirs ("It's mine").
//
// But never by a name taken from that folder: anything running as the
// person can make app/org.mozilla.firefox/…/files/<its own program> there,
// with Name=Firefox in its .desktop file, to get the click that lets it go.
// A name ABA shows as an app's own (Verdict.App) comes only from
// /var/lib/flatpak, which only root can write. A --user deploy is said as
// the program's own file name, in "a folder that says it is <ID>".

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// userFlatpakApp is the flatpak (app or runtime) a file is part of.
type userFlatpakApp struct {
	ID string // org.gnome.World.PikaBackup
	// Name: Pika Backup (its ID where it names none). Only for one
	// installed for everyone (see the top of this file); "" otherwise.
	Name string
}

var (
	ufMu    sync.Mutex
	ufCache = map[string]userFlatpakApp{} // by deploy folder; ID "" = not one
)

// userFlatpak is the flatpak installed for one person only that the file p
// is part of: p lies in a deployed app or runtime of a ~/.local/share/flatpak
// (…/app/<id>/<arch>/<branch>/<commit>/files/…) whose deploy record is
// there and whose metadata names that same ID. It vouches for nothing (the
// person can write all of it): it only says what the file is.
func userFlatpak(p string) (userFlatpakApp, bool) {
	app, kind, ok := flatpakDeployed(p, "/.local/share/flatpak/", false)
	return app, ok && kind != ""
}

// flatpakApp is the Flatpak app (not a runtime) installed for everyone
// (/var/lib/flatpak: only root can write there) that the file p is part
// of. Never one installed for one person (see the top of this file).
func flatpakApp(p string) (userFlatpakApp, bool) {
	app, kind, ok := flatpakDeployed(p, flatpakSystem, true)
	return app, ok && kind == "app" && app.Name != ""
}

// flatpakSystem is where Flatpak installs for everyone (a test's own).
var flatpakSystem = "/var/lib/flatpak/"

// flatpakDeployed is the deployed flatpak under mark (anchored: mark starts
// p) that p is part of, and whether it's an "app" or a "runtime"; ok is
// false when p isn't in one, or its records don't say so.
func flatpakDeployed(p, mark string, anchored bool) (app userFlatpakApp, kind string, ok bool) {
	i := strings.Index(p, mark)
	if i < 0 || anchored && i != 0 {
		return userFlatpakApp{}, "", false
	}
	parts := strings.Split(p[i+len(mark):], "/")
	if len(parts) < 7 || (parts[0] != "app" && parts[0] != "runtime") || parts[5] != "files" {
		return userFlatpakApp{}, "", false
	}
	for _, s := range parts[1:5] {
		if s == "" || s == "." || s == ".." {
			return userFlatpakApp{}, "", false
		}
	}
	deploy := p[:i+len(mark)] + strings.Join(parts[:5], "/")
	ufMu.Lock()
	app, seen := ufCache[deploy]
	ufMu.Unlock()
	if !seen {
		app = readUserFlatpak(deploy, parts[0], parts[1], anchored && mark == flatpakSystem)
		ufMu.Lock()
		if len(ufCache) > 256 {
			ufCache = map[string]userFlatpakApp{}
		}
		ufCache[deploy] = app
		ufMu.Unlock()
	}
	return app, parts[0], app.ID != ""
}

// flatpakAppOf is the Flatpak app a reader is part of: its own program, the
// script it runs or code it loaded is the app's (Pika Backup's borg: the
// runtime's python running the app's script). Never an app that only
// started it: a program run inside a Flatpak browser isn't the browser.
func flatpakAppOf(links []link) string {
	if len(links) == 0 {
		return ""
	}
	l := &links[0]
	for _, f := range []string{l.image, l.script, l.foreign} {
		if f == "" {
			continue
		}
		if app, ok := flatpakApp(f); ok {
			return app.Name
		}
	}
	return ""
}

// readUserFlatpak checks a deployed flatpak's records (its deploy file, and
// metadata naming id under [Application] or [Runtime]) and, for one
// installed for everyone (named), reads its name.
func readUserFlatpak(deploy, kind, id string, named bool) userFlatpakApp {
	if st, err := os.Lstat(filepath.Join(deploy, "deploy")); err != nil || !st.Mode().IsRegular() {
		return userFlatpakApp{}
	}
	section := "[Application]"
	if kind == "runtime" {
		section = "[Runtime]"
	}
	if iniValue(filepath.Join(deploy, "metadata"), section, "name") != id {
		return userFlatpakApp{}
	}
	app := userFlatpakApp{ID: id}
	if !named {
		return app // (its name would be its own word: see the top of this file)
	}
	app.Name = id
	if kind == "app" {
		desk := filepath.Join(deploy, "export", "share", "applications", id+".desktop")
		if n := iniValue(desk, "[Desktop Entry]", "Name"); n != "" && len(n) <= 80 {
			app.Name = n
		}
	}
	return app
}

// iniValue is key's value in section of the small key file at p ("" if
// none, or the file isn't a small regular one).
func iniValue(p, section, key string) string {
	st, err := os.Lstat(p)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 64<<10 {
		return ""
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	in := false
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(l, "[") {
			in = l == section
			continue
		}
		if k, v, ok := strings.Cut(l, "="); in && ok && strings.TrimSpace(k) == key {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// userFlatpakOf is the --user flatpak a link is judged by: its program, or
// the library or script in it that nobody vouches for. Never let a familiar
// script path obscure a separate source of unverified code.
func userFlatpakOf(l *link) (userFlatpakApp, bool) {
	if !l.rootOnly {
		return userFlatpak(l.image)
	}
	if l.foreign != "" {
		return userFlatpak(l.foreign)
	}
	if l.code == codeScript && l.script != "" && !l.scriptRO {
		return userFlatpak(l.script)
	}
	return userFlatpakApp{}, false
}

// userFlatpakWhy is the reason for a read by (or through) a program in a
// --user flatpak's folder: what it is (its own file's name, and the ID the
// folder claims: never a name from the folder, see the top of this file),
// why ABA can't vouch for it, and what to do if it's yours. mark says the
// same for the app, in the person's language.
func userFlatpakWhy(by string, l *link, app userFlatpakApp) (string, *FlatpakMark) {
	mark := &FlatpakMark{ID: app.ID, By: strings.TrimSuffix(by, " was started by ")}
	var who, does string
	if l.rootOnly {
		// (The runtime's program, root's, running code from the folder.)
		mark.Via = l.name
		who, does = l.name, "is running code from"
	} else {
		mark.File = filepath.Base(l.image)
		who, does = mark.File, "runs from"
	}
	head := who + " " + does
	if by != "" {
		head = by + who + ", which " + does
	}
	head += " a folder that says it is the Flatpak app " + app.ID
	return head + ", installed for your account only (flatpak --user): anything running as you can make or change that folder, so ABA can't tell it from a copy made to look like it. Only if you installed it yourself and just started it, choose \"This is my backup app\"", mark
}
