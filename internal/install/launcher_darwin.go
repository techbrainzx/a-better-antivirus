package install

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// appIcns is ABA.app's icon, made by installer/art/src/icons.mjs: Apple's
// squircle from 16 to 1024 pixels, each size drawn for itself.
//
//go:embed appicon.icns
var appIcns []byte

// appSources: an app program next to this aba (a test computer). The .pkg
// puts the whole of ABA.app in /Applications itself.
func appSources(self string) []string {
	return []string{filepath.Join(filepath.Dir(self), paths.AppExe)}
}

func appWhere() string { return "in Applications as \"ABA\"" }

// InfoPlist is the app bundle's Info.plist for version (the release's
// .pkg carries the same: scripts/release-macos.sh writes it with this).
//
// A beta (v1.2.3-beta.4) says 1.2.3: macOS wants plain numbers, and the
// release that follows its betas has the same, so the .pkg installs over
// them (docs/beta.md).
func InfoPlist(version string) string {
	v := strings.TrimPrefix(version, "v")
	if core, pre, ok := strings.Cut(v, "-"); ok && strings.HasPrefix(pre, "beta.") {
		v = core
	}
	if !Releasable(v) {
		v = "0.0.0"
	}
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleIdentifier</key>
	<string>` + paths.AppBundleID + `</string>
	<key>CFBundleName</key>
	<string>ABA</string>
	<key>CFBundleDisplayName</key>
	<string>ABA</string>
	<key>CFBundleExecutable</key>
	<string>` + paths.AppExe + `</string>
	<key>CFBundleIconFile</key>
	<string>aba</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>CFBundleShortVersionString</key>
	<string>` + v + `</string>
	<key>CFBundleVersion</key>
	<string>` + v + `</string>
	<key>LSMinimumSystemVersion</key>
	<string>14.0</string>
	<key>NSHighResolutionCapable</key>
	<true/>
	<key>LSApplicationCategoryType</key>
	<string>public.app-category.utilities</string>
</dict>
</plist>
`
}

// Releasable: "1.2.3" (a release's version, for the bundle).
func Releasable(v string) bool {
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if p == "" || strings.Trim(p, "0123456789") != "" {
			return false
		}
	}
	return true
}

// Icns is the app's icon in Apple's format.
func Icns() []byte { return appIcns }

// InstallApp puts the app program at src in place: a whole new ABA.app
// made beside the old one, then swapped in (a copy that's open keeps
// running from the old one, now gone). Whoever calls it has checked src.
func InstallApp(src string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if len(data) > maxApp || len(data) < 4 {
		return errors.New(src + " isn't the ABA app")
	}
	if m := binary.LittleEndian.Uint32(data); m != 0xfeedfacf && m != 0xbebafeca { // 64-bit Mach-O, or a universal one
		return errors.New(src + " isn't a Mac program")
	}
	bundle := paths.AppBundlePath()
	if err := mineOrNone(bundle); err != nil {
		return err
	}
	stage, err := stagingDir()
	if err != nil {
		return err
	}
	stamp := fmt.Sprint(time.Now().UnixNano())
	tmp := filepath.Join(stage, "ABA.app.new-"+stamp)
	os.RemoveAll(tmp)
	files := []struct {
		rel  string
		data []byte
		mode os.FileMode
	}{
		{"Contents/Info.plist", []byte(InfoPlist(InstalledVersion)), 0o644},
		{"Contents/Resources/aba.icns", Icns(), 0o644},
		{"Contents/MacOS/" + paths.AppExe, data, 0o755},
	}
	for _, f := range files {
		p := filepath.Join(tmp, f.rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			os.RemoveAll(tmp)
			return err
		}
		if err := os.WriteFile(p, f.data, f.mode); err != nil {
			os.RemoveAll(tmp)
			return err
		}
	}
	signBundle(tmp)
	// The modes the .pkg gives it, whatever the umask: the service's is
	// 077, and an update made ABA.app root's alone ("damaged", 2026-12-16).
	if err := publicTree(tmp, func(rel string) bool {
		return strings.HasPrefix(rel, "Contents/MacOS/")
	}); err != nil {
		os.RemoveAll(tmp)
		return err
	}
	// Made in ABA's own folder (root's alone), then swapped in whole: the
	// admin group may rename what's in /Applications, but nothing of the
	// new bundle was ever there half-made, and the old one goes back to
	// root's folder (in the new one's place) before it's deleted.
	if err := mineOrNone(bundle); err != nil {
		os.RemoveAll(tmp)
		return err
	}
	flag := uint32(unix.RENAME_EXCL)
	if _, err := os.Lstat(bundle); err == nil {
		flag = unix.RENAME_SWAP
	}
	if err := unix.RenamexNp(tmp, bundle, flag); err != nil {
		os.RemoveAll(tmp)
		return fmt.Errorf("putting ABA.app in place: %w", err)
	}
	os.RemoveAll(tmp) // the old one, now in root's folder (nothing if there was none)
	return appInPlace()
}

// stagingDir is a folder of root's alone, on the same volume as
// /Applications (the Data volume), where bundles are made and taken apart.
func stagingDir() (string, error) {
	d := filepath.Join(paths.SupportDir(), ".app-staging")
	if err := os.MkdirAll(d, 0o700); err != nil {
		return "", err
	}
	fi, err := os.Lstat(d)
	if err != nil {
		return "", err
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("%s isn't a folder", d)
	}
	if err := os.Chown(d, 0, 0); err != nil && os.Geteuid() == 0 {
		return "", err
	}
	return d, os.Chmod(d, 0o700)
}

// signBundle seals the bundle with an ad-hoc signature, unless its program
// carries a real one (a signed release's): then that stays.
func signBundle(bundle string) {
	exe := filepath.Join(bundle, "Contents", "MacOS", paths.AppExe)
	out, err := exec.Command("/usr/bin/codesign", "-d", "--verbose=1", exe).CombinedOutput()
	if err == nil && !strings.Contains(string(out), "Signature=adhoc") {
		return
	}
	exec.Command("/usr/bin/codesign", "--force", "--sign", "-", bundle).Run()
}

// mineOrNone: nothing at the bundle's place, or ABA's own app.
func mineOrNone(bundle string) error {
	fi, err := os.Lstat(bundle)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is there and isn't an app", bundle)
	}
	// Through os.Root: no link inside leads the read anywhere else.
	r, err := os.OpenRoot(bundle)
	if err != nil {
		return err
	}
	defer r.Close()
	b, err := r.ReadFile("Contents/Info.plist")
	if err != nil || !bytes.Contains(b, []byte("<string>"+paths.AppBundleID+"</string>")) {
		return fmt.Errorf("an app called %s is there already and isn't ABA's: ABA leaves it alone", filepath.Base(bundle))
	}
	return nil
}

// appInPlace: the bundle is root's (the .pkg's, or ours), and macOS knows
// about it.
func appInPlace() error {
	exec.Command("/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister", "-f", paths.AppBundlePath()).Run()
	return nil
}

// removeApp takes ABA.app away (only ABA's own), and what WebKit kept for
// it in the protected person's Library.
func removeApp() error {
	closeApps()
	bundle := paths.AppBundlePath()
	var errs []error
	if fi, err := os.Lstat(bundle); err == nil && fi.IsDir() {
		if err := mineOrNone(bundle); err != nil {
			errs = append(errs, err)
		} else if err := takeAway(bundle); err != nil {
			errs = append(errs, err)
		}
	}
	if stage, err := stagingDir(); err == nil {
		os.Remove(stage) // only when empty
	}
	if cfg, err := config.LoadConfig(); err == nil {
		id := paths.AppBundleID
		errs = append(errs, removeAppData(cfg.User.Profile, "Library/WebKit/"+id, "Library/Caches/"+id, "Library/HTTPStorages/"+id,
			"Library/Saved Application State/"+id+".savedState"))
	}
	return errors.Join(errs...)
}

// takeAway moves bundle into root's folder first (in /Applications the
// admin group could swap what's under it while it's being deleted), checks
// it's ABA's there, and deletes it there.
func takeAway(bundle string) error {
	stage, err := stagingDir()
	if err != nil {
		return err
	}
	exec.Command("/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister", "-u", bundle).Run()
	gone := filepath.Join(stage, fmt.Sprintf("ABA.app.old-%d", time.Now().UnixNano()))
	if err := unix.RenamexNp(bundle, gone, unix.RENAME_EXCL); err != nil {
		return err
	}
	if fi, err := os.Lstat(gone); err != nil || !fi.IsDir() || mineOrNone(gone) != nil {
		// Not ABA's after all (swapped meanwhile): put it back.
		unix.RenamexNp(gone, bundle, unix.RENAME_EXCL)
		return fmt.Errorf("%s changed while it was being removed", bundle)
	}
	return os.RemoveAll(gone)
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
		if err := r.RemoveAll(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// isApp: process pid runs the installed app's own file, as the kernel
// names it now (/Applications/ABA.app is root's: nobody else can put a
// program there).
func isApp(pid uint32) bool { return procinfo.RunsImage(pid, paths.InstalledApp()) }
