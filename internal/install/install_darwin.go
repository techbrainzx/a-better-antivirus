package install

// What installing takes on macOS beyond the shared plan: finding out who is
// being protected (the person who ran sudo, not root), checking this Mac can
// run Apple's eslogger, Full Disk Access for the service, and the `aba` link
// on the PATH.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/netguard"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/people"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
)

// CurrentUser is the person being protected: the person at this computer,
// not root (whom the installer runs as) or an administrator whose password
// was typed for them (see package people).
func CurrentUser() (config.UserInfo, error) { return people.Current() }

// removeOldVersions clear away what the first version left: a second copy of the
// program ("aba") inside the app bundle.
func removeOldVersions() []Step {
	return []Step{{Name: "Tidying the app", Soft: true, Run: func() (string, error) {
		old := filepath.Join(paths.InstallDir(), paths.CommandName)
		if _, err := os.Lstat(old); err != nil {
			return "", nil
		}
		if err := os.Remove(old); err != nil {
			return "", err
		}
		return "removed an old second copy of the program", nil
	}}}
}

// detectionSteps check that this Mac can run what ABA watches baits with.
// Nothing has to be switched on in the system (Full Disk Access is asked for
// once the service runs: permissionSteps).
func detectionSteps() []Step {
	return []Step{{Name: "Checking that this Mac can watch files", Run: func() (string, error) {
		out, _ := exec.Command("/usr/bin/sw_vers", "-productVersion").Output()
		v := strings.TrimSpace(string(out))
		major, _ := strconv.Atoi(strings.Split(v, ".")[0])
		if major != 0 && major < 14 {
			return "", fmt.Errorf("ABA needs macOS 14 or newer (this Mac has %s)", v)
		}
		if _, err := os.Stat("/usr/bin/eslogger"); err != nil {
			return "", errors.New("this Mac has no /usr/bin/eslogger, which ABA watches files with")
		}
		return "macOS " + v + ", Apple's Endpoint Security (eslogger)", nil
	}}}
}

// restoreSteps undo what's left in the system on uninstall: the network
// rules (whatever was isolated was released a step earlier) and the Full
// Disk Access entry.
func restoreSteps() []Step {
	return []Step{{Name: "Removing network rules and Full Disk Access", Soft: true, Run: func() (string, error) {
		err := netguard.RemoveAll()
		exec.Command("/usr/bin/tccutil", "reset", "SystemPolicyAllFiles", paths.BundleID).Run()
		return "", err
	}}}
}

// permissionSteps ask for Full Disk Access, which macOS only lets the person
// at the screen give: without it the service can't watch the baits. The
// service has already asked for it once, which is what put "File Access
// Monitor" in the list; switching it on takes effect at once.
func permissionSteps() []Step {
	return []Step{{Name: "Full Disk Access: switch on \"" + paths.ServiceDisplayName + "\" (ABA's background service) in the window that opens", Soft: true, Run: func() (string, error) {
		if svcctl.Watching() {
			return "already on", nil
		}
		opened := svcctl.OpenFullDiskAccess() == nil
		deadline := time.Now().Add(5 * time.Minute)
		if !opened {
			deadline = time.Now().Add(20 * time.Second)
		}
		// From the .pkg installer: the window is open, and the alert that
		// follows says it again if it stays off. The installer doesn't wait.
		if os.Getenv("ABA_NO_WAIT") == "1" {
			deadline = time.Now().Add(3 * time.Second)
		}
		for time.Now().Before(deadline) {
			if svcctl.Watching() {
				return "on: the service is watching the baits", nil
			}
			time.Sleep(500 * time.Millisecond)
		}
		svcctl.Send(svcctl.CheckNow)
		return "", fmt.Errorf("not switched on yet. Until it is, ABA can't see the baits being opened: open System Settings > Privacy & Security > Full Disk Access and switch on \"%s\" (ABA's background service; `aba doctor` checks)", paths.ServiceDisplayName)
	}}}
}

// The command people type is a link in /usr/local/bin, which is on
// everyone's PATH, to the installed program.
const pathLink = "/usr/local/bin/" + paths.CommandName

// ours: the link goes to ABA's program (or to where the first version put a
// second copy of it, "aba" next to the service's).
func ours(dir string) bool {
	target, err := os.Readlink(pathLink)
	return err == nil && (target == filepath.Join(dir, paths.CLIExe) || target == filepath.Join(dir, paths.CommandName))
}

func current(dir string) bool {
	target, err := os.Readlink(pathLink)
	return err == nil && target == filepath.Join(dir, paths.CLIExe)
}

// AddToPath makes `aba` in dir something people can type in a terminal.
func AddToPath(dir string) error {
	if current(dir) {
		return nil
	}
	if ours(dir) {
		os.Remove(pathLink) // the first version's link, to a copy that's gone
	}
	if _, err := os.Lstat(pathLink); err == nil {
		return fmt.Errorf("%s already exists and isn't ABA's: run %s directly, or remove it", pathLink, filepath.Join(dir, paths.CLIExe))
	}
	if err := os.MkdirAll(filepath.Dir(pathLink), 0o755); err != nil {
		return err
	}
	return os.Symlink(filepath.Join(dir, paths.CLIExe), pathLink)
}

// RemoveFromPath undoes AddToPath.
func RemoveFromPath(dir string) error {
	if !ours(dir) {
		return nil
	}
	return os.Remove(pathLink)
}

// deleteProgramFiles removes the app on uninstall (a running program can be
// deleted on macOS, the one doing the uninstalling included), and ABA's
// folder if nothing else is left in it.
func deleteProgramFiles() (string, error) {
	if err := os.RemoveAll(paths.AppBundle()); err != nil {
		return "", err
	}
	// What the installer package left: its log, and macOS's record that the
	// package is installed (pkgutil --pkgs).
	os.Remove(filepath.Join(paths.SupportDir(), "install.log"))
	// and the lists that sit beside the program here (elsewhere they're in
	// its folder, gone with it): where baits go, and the mining pools.
	os.Remove(baits.PlacesFile())
	os.Remove(filepath.Join(paths.SupportDir(), "miner-pools.txt"))
	exec.Command("/usr/sbin/pkgutil", "--forget", paths.BundleID+".pkg").Run()
	os.Remove(paths.SupportDir()) // only if empty: the data folder may be kept
	return "", nil
}

// tidyAfterData removes the support folder once the data folder inside it
// is gone too (uninstall --purge).
func tidyAfterData() { os.Remove(paths.SupportDir()) }

// scheduleDelete deletes p (see deleteProgramFiles: now always works).
func scheduleDelete(p string) { os.Remove(p) }

// labelSteps: no security policy here that cares about the program's label.
func labelSteps() []Step { return nil }

// LabelProgramFiles runs after an update put new program files in place:
// nothing to label here.
func LabelProgramFiles() (string, error) { return "", nil }
