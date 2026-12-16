package install

import (
	_ "embed"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

//go:embed appicon.png
var appIcon []byte

// appSources: where an app to install may be: next to this aba (a tarball
// unpacked by root, a test computer) and where the .deb and .rpm put it.
func appSources(self string) []string {
	return []string{filepath.Join(filepath.Dir(self), paths.AppExe), paths.PackagedApp()}
}

func appWhere() string { return "in your applications as \"ABA\"" }

// InstallApp puts the app program at src in place with its launcher entry.
// Whoever calls it has checked src (a root-only place, or the release's
// signed checksum list).
func InstallApp(src string) error {
	fi, err := os.Stat(src)
	if err != nil {
		return err
	}
	if fi.Size() > maxApp {
		return errors.New(src + " is too big to be the ABA app")
	}
	if err := os.MkdirAll(paths.InstallDir(), 0o755); err != nil {
		return err
	}
	if err := CopyFile(src, paths.InstalledApp()); err != nil {
		return err
	}
	os.Chmod(paths.InstalledApp(), 0o755)
	if _, err := LabelProgramFiles(); err != nil {
		return err
	}
	return appInPlace()
}

// desktopEntry is the app in the desktop's list of applications. It asks
// for an administrator's password as it opens (--elevate), as the Start
// menu's ABA asks Windows for administrator rights.
func desktopEntry() string {
	return "[Desktop Entry]\n" +
		"Type=Application\n" +
		"Name=ABA\n" +
		"GenericName=A Better Antivirus\n" +
		"Comment=Whether you're protected, and anything ABA caught\n" +
		"Exec=" + paths.InstalledApp() + " --elevate\n" +
		"TryExec=" + paths.InstalledApp() + "\n" +
		"Icon=aba\n" +
		"Terminal=false\n" +
		"Categories=System;Security;\n" +
		"Keywords=antivirus;security;stealer;\n" +
		"StartupWMClass=aba-app\n"
}

// appInPlace installs the desktop entry and icon.
func appInPlace() error {
	files := []struct {
		path string
		data []byte
	}{{paths.AppIcon(), appIcon}, {paths.AppDesktopEntry(), []byte(desktopEntry())}}
	for _, f := range files {
		_, err := putShared(f.path, f.data)
		if err != nil {
			return err
		}
	}
	refreshDesktop()
	return nil
}

// putShared puts data at path for everyone to read (0644), and says whether
// it wrote it. The mode is set by hand: the service refreshes these files
// after an update under its own umask 077. Restore public read access
// even when the contents are unchanged.
func putShared(path string, data []byte) (bool, error) {
	made := missingFolders(filepath.Dir(path))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	noteMadeFolders(madeFoldersFile(), made)
	if b, err := os.ReadFile(path); err == nil && string(b) == string(data) {
		if fi, err := os.Lstat(path); err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o044 != 0o044 {
			if err := os.Chmod(path, fi.Mode().Perm()|0o644); err != nil {
				return false, err
			}
		}
		return false, nil
	}
	tmp := path + ".new"
	os.Remove(tmp)
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return false, err
	}
	if err := os.Chmod(tmp, 0o644); err != nil { // whatever the umask
		os.Remove(tmp)
		return false, err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return false, err
	}
	return true, nil
}

func refreshDesktop() {
	if p, err := exec.LookPath("update-desktop-database"); err == nil {
		exec.Command(p, "-q", filepath.Dir(paths.AppDesktopEntry())).Run()
	}
	if p, err := exec.LookPath("gtk-update-icon-cache"); err == nil {
		exec.Command(p, "-q", "-t", "-f", "/usr/local/share/icons/hicolor").Run()
	}
}

// removeApp takes the app away: the program (with the program folder, on
// uninstall), its launcher entry and icon, and what WebKit kept for it in
// the protected person's home.
func removeApp() error {
	stopIconUnits()
	closeApps()
	forgetIconUnits()
	var errs []error
	for _, p := range []string{paths.InstalledApp(), paths.AppGrantProgram(), paths.AppConfirmProgram(), paths.AppDesktopEntry(), paths.AppIcon(), paths.PolkitAction()} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	refreshDesktop()
	removeMadeFolders(madeFoldersFile())
	if cfg, err := config.LoadConfig(); err == nil {
		errs = append(errs, removeAppData(cfg.User.Profile, ".local/share/aba-app", ".cache/aba-app"))
	}
	return errors.Join(errs...)
}

// removeAppData removes what the app's WebKit kept in home (rel are inside
// it). Through os.Root: nothing the person put there leads root out of
// their home.
func removeAppData(home string, rel ...string) error {
	if home == "" || !filepath.IsAbs(home) || home == "/" {
		return nil
	}
	r, err := os.OpenRoot(home)
	if err != nil {
		return nil
	}
	defer r.Close()
	var errs []error
	for _, p := range rel {
		if strings.Contains(p, "..") {
			continue
		}
		if err := r.RemoveAll(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// isApp: process pid runs the installed app's own file (see runsFrom).
func isApp(pid uint32) bool {
	return runsFrom("/proc", int(pid), paths.InstallDir(), paths.InstalledApp())
}

// The tray icon runs in a systemd-run unit per person, aba-tray-<uid>
// (session.iconUnit). Uninstall stops it, and once the app is gone forgets
// one that failed, so `systemctl --failed` never lists ABA after it's
// gone (desktop-round-8: aba-tray-1000.service "loaded failed" was left).
const iconUnits = "aba-tray-*.service"

var systemctl = func(args ...string) { exec.Command("systemctl", args...).Run() }

func stopIconUnits()   { systemctl("stop", iconUnits) }
func forgetIconUnits() { systemctl("reset-failed", iconUnits) }

// The folders the app's files go in (/usr/local/share/applications, the
// icon's) are made when they aren't there, and taken away again with the
// app, once nothing but what ABA's own refresh left is in them. A folder
// that was there before is never touched; one made by an older ABA, which
// kept no note of it, is left. (Ubuntu, final Linux run line 1: removing
// ABA left /usr/local/share/applications with an empty mimeinfo.cache and
// /usr/local/share/icons/hicolor/256x256/apps.)

// madeFoldersFile is the note of the folders ABA made: in its program
// folder (root's), which uninstall deletes after the app.
func madeFoldersFile() string { return filepath.Join(paths.InstallDir(), "made-folders") }

// missingFolders: dir and those above it that aren't there yet, deepest
// first.
func missingFolders(dir string) []string {
	var out []string
	for d := filepath.Clean(dir); d != "/" && d != "."; d = filepath.Dir(d) {
		if _, err := os.Lstat(d); err == nil {
			break
		}
		out = append(out, d)
	}
	return out
}

// noteMadeFolders adds made to the note at file (if it can: without the
// note the folders stay, as before).
func noteMadeFolders(file string, made []string) {
	if len(made) == 0 {
		return
	}
	have := readMadeFolders(file)
	for _, d := range made {
		if !slices.Contains(have, d) {
			have = append(have, d)
		}
	}
	os.WriteFile(file, []byte(strings.Join(have, "\n")+"\n"), 0o600)
}

func readMadeFolders(file string) []string {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = filepath.Clean(l); filepath.IsAbs(l) && l != "/" && !strings.Contains(l, "..") {
			out = append(out, l)
		}
	}
	return out
}

// removeMadeFolders takes away each folder in the note that holds nothing
// but a cache the desktop's refresh wrote (an empty mimeinfo.cache, an
// icon-theme.cache), deepest first; one that holds anything else stays,
// and so does every folder above it.
func removeMadeFolders(file string) {
	dirs := readMadeFolders(file)
	sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
	var kept []string
	for _, d := range dirs {
		if !emptyButCaches(d) {
			if _, err := os.Lstat(d); err == nil {
				kept = append(kept, d)
			}
			continue
		}
		for _, c := range []string{"mimeinfo.cache", "icon-theme.cache"} {
			os.Remove(filepath.Join(d, c))
		}
		if os.Remove(d) != nil {
			kept = append(kept, d)
		}
	}
	if len(kept) == 0 {
		os.Remove(file)
		return
	}
	os.WriteFile(file, []byte(strings.Join(kept, "\n")+"\n"), 0o600)
}

// emptyButCaches: d is a plain folder (no link) holding nothing, or only an
// empty mimeinfo.cache ("[MIME Cache]") and an icon-theme.cache.
func emptyButCaches(d string) bool {
	fi, err := os.Lstat(d)
	if err != nil || !fi.IsDir() {
		return false
	}
	ents, err := os.ReadDir(d)
	if err != nil {
		return false
	}
	for _, e := range ents {
		switch {
		case e.Name() == "icon-theme.cache" && e.Type().IsRegular():
		case e.Name() == "mimeinfo.cache" && e.Type().IsRegular():
			b, err := os.ReadFile(filepath.Join(d, e.Name()))
			if err != nil || strings.TrimSpace(string(b)) != "[MIME Cache]" {
				return false
			}
		default:
			return false
		}
	}
	return true
}
