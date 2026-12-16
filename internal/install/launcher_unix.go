//go:build linux || darwin

package install

// The desktop app on macOS and Linux (docs/app-unix.md): installed by ABA
// itself, like on Windows, whichever way ABA came. The .deb and .rpm put it
// in /usr/lib/a-better-antivirus and `aba install` copies it into the
// program folder with a launcher entry; the macOS .pkg puts ABA.app in
// /Applications. A copy is only taken from a place root alone could have
// put it (every folder on the way root's): anything else next to aba (a
// download folder) is left alone, and the service fetches this version's
// app from the release instead, checked against the signed checksum list
// (update.KeepApp).

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// AppWanted reports whether the app belongs here: it wasn't left out on
// purpose (ABA_NO_APP=1 at install).
func AppWanted() bool { return !fileExists(paths.AppOffFile()) }

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// maxApp is the most an app program may be.
const maxApp = 96 << 20

func appSteps(version string) []Step {
	self, _ := os.Executable()
	return []Step{{Name: "Installing the ABA app", Soft: true, Run: func() (string, error) { return installApp(self) }}}
}

func removeAppSteps() []Step {
	return []Step{{Name: "Removing the ABA app", Soft: true, Run: func() (string, error) {
		err := removeApp()
		// The service's socket for it (the service is gone by now).
		dir := paths.AppSocketDir()
		if fi, e := os.Lstat(filepath.Join(dir, "helper.sock")); e == nil && fi.Mode()&os.ModeSocket != 0 {
			os.Remove(filepath.Join(dir, "helper.sock"))
		}
		os.Remove(dir) // only when empty
		return "", err
	}}}
}

// RefreshApp runs after an update: the launcher entry is put back in step
// with the app (an install from before the app gets it with the app).
func RefreshApp(version string) error {
	if !fileExists(paths.InstalledApp()) {
		return nil
	}
	return appInPlace()
}

// installApp installs the app that came with this aba, or leaves it out
// when asked (ABA_NO_APP=1). With neither, the install keeps what it has,
// and without any, the service fetches its release's (update.KeepApp).
func installApp(self string) (string, error) {
	if os.Getenv("ABA_NO_APP") == "1" {
		return "left out, as asked", leaveAppOut()
	}
	if !AppWanted() {
		return "left out, as asked earlier", nil
	}
	for _, src := range appSources(self) {
		if src == paths.InstalledApp() {
			continue
		}
		if fi, err := os.Lstat(src); err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if err := RootOnly(src); err != nil {
			continue // not root's to vouch for: the service fetches the release's
		}
		if err := InstallApp(src); err != nil {
			return "", err
		}
		return appWhere(), nil
	}
	if fileExists(paths.InstalledApp()) {
		return appWhere(), appInPlace()
	}
	return "ABA will fetch the desktop program from the release in a few minutes", nil
}

// leaveAppOut removes the app and remembers that, so updates don't bring
// it back.
func leaveAppOut() error {
	if err := os.MkdirAll(filepath.Dir(paths.AppOffFile()), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(paths.AppOffFile(), []byte("The ABA app was disabled during installation: updates don't install it. Delete this file to get it back.\n"), 0o644); err != nil {
		return err
	}
	return removeApp()
}

// closeApps ends every copy of the app that's open (it's about to go),
// unless the app itself asked for this (SpareCallingApp): it still has to
// show the bait tokens' links, and closes itself right after.
//
// A copy of the app is a process running the installed app's very file
// (isApp), never one that's only called aba-app: anyone can name a
// program that. Each is signalled through procinfo.SignalIf, so a process
// number that changes hands meanwhile isn't.
func closeApps() {
	if spareApp {
		return
	}
	closeAppsWith(isApp, 3*time.Second)
}

// closeAppsWith asks the processes isApp picks to close (SIGTERM), waits
// up to wait for them to go, then ends those left (SIGKILL).
func closeAppsWith(isApp func(pid uint32) bool, wait time.Duration) {
	if signalApps(isApp, unix.SIGTERM) == 0 {
		return
	}
	// It closes its window first (a few seconds at most); then it's ended.
	for end := time.Now().Add(wait); time.Now().Before(end); {
		time.Sleep(100 * time.Millisecond)
		if len(appPIDs(isApp)) == 0 {
			return
		}
	}
	signalApps(isApp, unix.SIGKILL)
}

// appPIDs are the processes isApp picks.
func appPIDs(isApp func(pid uint32) bool) []uint32 {
	snap, err := procinfo.Snapshot()
	if err != nil {
		return nil
	}
	self := uint32(os.Getpid())
	var out []uint32
	for pid := range snap {
		if pid > 1 && pid != self && isApp(pid) {
			out = append(out, pid)
		}
	}
	return out
}

// signalApps sends sig to each process isApp picks (checked again as it's
// sent). It says how many it went to.
func signalApps(isApp func(pid uint32) bool, sig unix.Signal) int {
	n := 0
	for _, pid := range appPIDs(isApp) {
		if sent, _ := procinfo.SignalIf(pid, sig, func() bool { return isApp(pid) }); sent {
			n++
		}
	}
	return n
}

var spareApp bool

// SpareCallingApp: the uninstall was asked for in the app (--from-app):
// leave it open. It reports whether there is one to leave.
func SpareCallingApp() bool {
	spareApp = true
	return fileExists(paths.InstalledApp())
}

// RootOnly checks that p and every folder above it are root's and that
// nobody else may write to them (a folder others may write to has to have
// the sticky bit, which keeps their hands off what's root's). macOS's
// /Applications is the admin group's to write too: they can rename what's
// in it, never change what's inside a bundle of root's.
func RootOnly(p string) error {
	for cur := p; ; cur = filepath.Dir(cur) {
		fi, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return errors.New("can't tell whose " + cur + " is")
		}
		if st.Uid != 0 {
			return fmt.Errorf("%s isn't root's", cur)
		}
		perm := fi.Mode()
		writable := perm.Perm()&0o022 != 0
		adminApps := cur == "/Applications" && st.Gid == 80 && perm.Perm()&0o002 == 0
		if writable && !(fi.IsDir() && perm&os.ModeSticky != 0) && !adminApps {
			return fmt.Errorf("others may change %s", cur)
		}
		if cur == "/" || cur == "." {
			return nil
		}
	}
}
