package svcctl

// The service on macOS is a launchd daemon. It keeps the neutral name the
// Windows service has ("File Access Monitor"), for the same reason: no need
// to tell a stealer listing services what this is.
//
// It runs a program inside an app bundle (see paths_darwin.go) and the daemon
// names that bundle (AssociatedBundleIdentifiers). That's what makes it show
// up as "File Access Monitor" in System Settings' Full Disk Access list, where
// it has to be switched on: the service watches baits through Apple's
// eslogger, which only runs for a program with Full Disk Access.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

const (
	// Label is the launchd job's name.
	Label     = paths.BundleID
	plistFile = "/Library/LaunchDaemons/" + Label + ".plist"
	target    = "system/" + Label
)

// ReadyFile is where the running service writes its PID once it's watching
// the baits (or has given up waiting to: see service_darwin.go). Start waits
// for it.
func ReadyFile() string { return filepath.Join(paths.DataDir(), "ready") }

// WatchingFile exists while the running service is watching the baits (it
// has Full Disk Access and eslogger runs). It holds the service's PID.
func WatchingFile() string { return filepath.Join(paths.DataDir(), "watching") }

// Watching reports whether the running service is watching the baits.
func Watching() bool {
	b, err := os.ReadFile(WatchingFile())
	if err != nil {
		return false
	}
	_, state, pid, err := job()
	return err == nil && state == "running" && pid > 0 && strings.TrimSpace(string(b)) == strconv.Itoa(pid)
}

// launchctl runs /bin/launchctl (a variable: tests stand in for launchd).
var launchctl = runLaunchctl

// pause waits between tries (a variable: tests don't wait).
var pause = time.Sleep

func runLaunchctl(args ...string) (string, error) {
	out, err := exec.Command("/bin/launchctl", args...).CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		if text != "" {
			return text, fmt.Errorf("launchctl %s: %s", strings.Join(args, " "), firstLine(text))
		}
		return text, fmt.Errorf("launchctl %s: %w", strings.Join(args, " "), err)
	}
	return text, nil
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	return l
}

var (
	stateRe = regexp.MustCompile(`(?m)^\tstate = ([^\r\n]+)`)
	pidRe   = regexp.MustCompile(`(?m)^\tpid = (\d+)`)
)

// job reports whether launchd has the daemon loaded, its state ("running",
// "not running"…) and its PID (0: none).
func job() (loaded bool, state string, pid int, err error) {
	out, err := launchctl("print", target)
	if err != nil {
		if strings.Contains(out, "Could not find service") || strings.Contains(err.Error(), "Could not find service") {
			return false, "", 0, nil
		}
		return false, "", 0, err
	}
	if m := stateRe.FindStringSubmatch(out); m != nil {
		state = strings.TrimSpace(m[1])
	} else {
		return false, "", 0, errors.New("launchd didn't report the service state")
	}
	if m := pidRe.FindStringSubmatch(out); m != nil {
		pid, err = strconv.Atoi(m[1])
		if err != nil {
			return false, "", 0, err
		}
	}
	if state == "running" && pid <= 0 {
		return false, "", 0, errors.New("launchd didn't report the running service's process ID")
	}
	return true, state, pid, nil
}

// Status reports whether the service is installed and running. It works
// without root.
func Status() (State, error) {
	if _, err := os.Stat(plistFile); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return NotInstalled, nil
		}
		return Unknown, err
	}
	loaded, state, pid, err := job()
	switch {
	case err != nil:
		return Unknown, err
	case !loaded:
		return Stopped, nil
	case state == "running" && pid > 0:
		return Running, nil
	case state == "spawn scheduled" || state == "spawning":
		return Starting, nil
	}
	return Stopped, nil
}

// infoPlist makes the program folder an app bundle that never shows a window
// or a Dock icon.
func infoPlist() string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleIdentifier</key>
	<string>` + paths.BundleID + `</string>
	<key>CFBundleName</key>
	<string>` + paths.ServiceDisplayName + `</string>
	<key>CFBundleDisplayName</key>
	<string>` + paths.ServiceDisplayName + `</string>
	<key>CFBundleExecutable</key>
	<string>` + paths.ServiceExe + `</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>LSMinimumSystemVersion</key>
	<string>14.0</string>
	<key>LSBackgroundOnly</key>
	<true/>
	<key>LSUIElement</key>
	<true/>
</dict>
</plist>
`
}

// plistText is the daemon: root, started at boot, restarted if it ever dies.
func plistText(exe string) string {
	esc := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + Label + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + esc(exe) + `</string>
		<string>service</string>
		<string>run</string>
	</array>
	<key>AssociatedBundleIdentifiers</key>
	<array>
		<string>` + paths.BundleID + `</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>2</integer>
	<key>ExitTimeOut</key>
	<integer>25</integer>
	<key>Umask</key>
	<integer>63</integer>
	<key>ProcessType</key>
	<string>Standard</string>
</dict>
</plist>
`
}

// InstallOrUpdate registers the service to run exe at boot, as root,
// restarting automatically if it ever dies. exe is the bundle's main program
// (paths.InstalledService): this also writes the bundle's description and,
// unless the program carries a real signature already, signs the bundle
// ad hoc so that macOS can tell it apart from anything else.
func InstallOrUpdate(exe string) error {
	// A bundle that comes signed (the .pkg) has its own description, covered
	// by its signature: it's left as it is. A bare program gets one.
	contents := filepath.Dir(filepath.Dir(exe))
	if exec.Command("/usr/bin/codesign", "--verify", "--strict", paths.AppBundle()).Run() != nil {
		if err := os.WriteFile(filepath.Join(contents, "Info.plist"), []byte(infoPlist()), 0o644); err != nil {
			return err
		}
	}
	if err := sealBundle(); err != nil {
		return err
	}
	// Run through a link named "ABA": how Login Items names the daemon
	// (paths.ServiceLink). Without it, the program itself.
	run := exe
	if paths.PlaceLink(paths.ServiceLink(), exe) == nil {
		run = paths.ServiceLink()
	}
	if err := os.WriteFile(plistFile, []byte(plistText(run)), 0o644); err != nil {
		return err
	}
	os.Chown(plistFile, 0, 0)
	return os.Chmod(plistFile, 0o644)
}

// sealBundle signs the app bundle ad hoc when its signature no longer
// covers what's in it (after an update swapped its program files), unless
// the program carries a real (Developer ID) signature of its own, which a
// release that comes as a signed bundle keeps. macOS tells the service apart
// from anything else by that signature.
func sealBundle() error {
	bundle := paths.AppBundle()
	// Only the program may be in Contents/MacOS (tidy.go): v0.12.x left its
	// list of mining pools there, and codesign refuses to sign around it.
	// (What can't be moved away is for codesign to report below.)
	tidyProgramDir(paths.InstallDir(), paths.ServiceExe, nil)
	if exec.Command("/usr/bin/codesign", "--verify", "--strict", bundle).Run() == nil {
		return nil
	}
	if provenance.Verify(paths.InstalledService()).Valid {
		return fmt.Errorf("the signature of %s doesn't match its files", bundle)
	}
	if out, err := exec.Command("/usr/bin/codesign", "--force", "--sign", "-", "--identifier", paths.BundleID, bundle).CombinedOutput(); err != nil {
		return fmt.Errorf("sign %s: %v (%s)", bundle, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Start starts the service and waits until it's protecting: it writes
// ReadyFile once the baits are watched (or once it has waited long enough
// for Full Disk Access).
func Start() error {
	if st, err := Status(); err != nil {
		return err
	} else if st != Running {
		if err := sealBundle(); err != nil {
			return err
		}
		if err := loadPatiently(60); err != nil {
			return fmt.Errorf("%w (see %s)", err, paths.LogFile())
		}
	}
	return waitReady(ReadyFile(), time.Now().Add(40*time.Second))
}

func waitReady(file string, deadline time.Time) error {
	for time.Now().Before(deadline) {
		loaded, state, pid, err := job()
		if err != nil {
			return err
		}
		if !loaded {
			// The job went away under us: a bootout still in progress (the
			// old version's, at an update) finished after the kickstart.
			if err := loadPatiently(20); err != nil {
				return err
			}
		} else if state == "running" && pid > 0 {
			if b, err := os.ReadFile(file); err == nil && strings.TrimSpace(string(b)) == strconv.Itoa(pid) {
				return nil
			}
		} else if state != "" && state != "spawn scheduled" && state != "spawning" && state != "running" && time.Until(deadline) < 30*time.Second {
			return fmt.Errorf("the service didn't start (launchd says %q; see %s)", state, paths.LogFile())
		}
		pause(200 * time.Millisecond)
	}
	return fmt.Errorf("the service didn't start in time (see %s)", paths.LogFile())
}

// stop stops the service and waits until it's gone (no service: nothing to
// do). launchd would restart a daemon that's only killed, so it's unloaded;
// Start loads it again.
func stop() error {
	loaded, _, pid, err := job()
	if err != nil || !loaded {
		return err
	}
	if err := bootoutPatiently(120); err != nil {
		return err
	}
	if pid <= 0 {
		return nil
	}
	return waitExit(func() error { return unix.Kill(pid, 0) }, 150)
}

func waitExit(probe func() error, tries int) error {
	for i := 0; ; i++ {
		if err := probe(); errors.Is(err, unix.ESRCH) {
			return nil
		} else if err != nil {
			return fmt.Errorf("checking whether the service stopped: %w", err)
		}
		if i >= tries {
			return errors.New("the service process didn't stop in time")
		}
		pause(200 * time.Millisecond)
	}
}

// bootoutPatiently unloads the daemon and waits until launchd has. launchctl
// stops waiting before launchd does ("Boot-out failed: 36: Operation now in
// progress" for a service slow to end, or one still starting) while launchd
// goes on removing it: that's no failure, and an update that took it for one
// left the old version running (Windows' version of this: PC round 4). The
// bootout is asked again every second meanwhile, up to tries × 250 ms.
func bootoutPatiently(tries int) error {
	_, err := launchctl("bootout", target)
	for i := 1; err != nil; i++ {
		if loaded, _, _, queryErr := job(); queryErr == nil && !loaded {
			return nil
		}
		if i >= tries {
			return err
		}
		pause(250 * time.Millisecond)
		if i%4 == 0 {
			if _, e := launchctl("bootout", target); e == nil {
				err = nil
			}
		}
	}
	return nil
}

// loadPatiently has launchd run the daemon: bootstrap, or kickstart when
// it's loaded already. Right after a bootout, launchd may still be removing
// the old job: a bootstrap then fails ("5: Input/output error", "37:
// Operation already in progress") and a kickstart may hit a job that's
// leaving. Until it has gone, it's tried again, 250 ms apart, up to tries
// times; the job loaded and running meanwhile is fine. (An update took that
// moment for the new version failing and rolled back: Windows' version of
// this, PC round 4.)
func loadPatiently(tries int) error {
	for i := 1; ; i++ {
		var err error
		if loaded, state, pid, queryErr := job(); queryErr != nil {
			err = queryErr
		} else if loaded {
			if state == "running" && pid > 0 {
				return nil
			}
			_, err = launchctl("kickstart", target)
		} else {
			_, err = launchctl("bootstrap", "system", plistFile)
		}
		if err == nil {
			return nil
		}
		if i >= tries {
			return err
		}
		pause(250 * time.Millisecond)
	}
}

// Delete stops the service and unregisters it (no service: nothing to do).
func Delete() error {
	expectStop(config.StopByABA)
	if err := Stop(); err != nil {
		return err
	}
	if err := os.Remove(plistFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	os.Remove(paths.ServiceLink())
	return nil
}

// How each Signal travels to the service: as a Unix signal to its process,
// which only root can send.
var signals = map[Signal]unix.Signal{Reload: unix.SIGHUP, CheckNow: unix.SIGUSR1, Released: unix.SIGUSR2}

// Send tells the running service something (see Signal).
func Send(sig Signal) error {
	s, ok := signals[sig]
	if !ok {
		return fmt.Errorf("unknown signal %d", sig)
	}
	_, _, pid, err := job()
	if err != nil {
		return err
	}
	if pid <= 1 {
		return errors.New("the service isn't running")
	}
	return unix.Kill(pid, s)
}

// ConsoleUser is the person logged in at the screen: the owner of
// /dev/console.
func ConsoleUser() (uint32, bool) {
	fi, err := os.Stat("/dev/console")
	if err != nil {
		return 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}

// fdaPane is System Settings > Privacy & Security > Full Disk Access.
const fdaPane = "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_AllFiles"

// OpenFullDiskAccess opens the Full Disk Access settings for the person at
// the screen (not as root: System Settings belongs to them).
func OpenFullDiskAccess() error {
	uid, ok := ConsoleUser()
	if !ok || uid == 0 {
		return errors.New("nobody is logged in at the screen")
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return err
	}
	return exec.Command("/bin/launchctl", "asuser", u.Uid, "/usr/bin/sudo", "-u", u.Username, "/usr/bin/open", fdaPane).Run()
}

// Name is how the service is listed: its launchd job.
func Name() string { return Label }

// Program is the program the launchd daemon runs (the first of its
// ProgramArguments; through paths.ServiceLink, where that points).
func Program() (string, error) {
	b, err := os.ReadFile(plistFile)
	if err != nil {
		return "", err
	}
	p, err := programArg(string(b))
	if err == nil && p == paths.ServiceLink() {
		if t, e := os.Readlink(p); e == nil {
			return t, nil
		}
	}
	return p, err
}

var firstProgramArg = regexp.MustCompile(`<key>ProgramArguments</key>\s*<array>\s*<string>([^<]*)</string>`)

func programArg(plist string) (string, error) {
	m := firstProgramArg.FindStringSubmatch(plist)
	if m == nil {
		return "", fmt.Errorf("%s has no ProgramArguments", plistFile)
	}
	return strings.NewReplacer("&lt;", "<", "&gt;", ">", "&amp;", "&").Replace(m[1]), nil
}

// Enabled reports whether the service starts with the Mac: its daemon is
// there and launchd hasn't been told to leave it off.
func Enabled() (bool, error) {
	if _, err := os.Stat(plistFile); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	out, err := launchctl("print-disabled", "system")
	if err != nil {
		return false, err
	}
	return !disabledIn(out, Label), nil
}

// disabledIn: launchctl print-disabled lists label as disabled
// (`"label" => disabled`, or `=> true` on older macOS).
func disabledIn(out, label string) bool {
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=>")
		if ok && strings.Trim(strings.TrimSpace(k), `"`) == label {
			v = strings.TrimSpace(v)
			return v == "disabled" || v == "true"
		}
	}
	return false
}

// startBlocked: launchd was told to leave the daemon off, so it won't
// start it.
func startBlocked() error {
	if en, err := Enabled(); err == nil && !en {
		if _, err := os.Stat(plistFile); err == nil {
			return fmt.Errorf("launchd was told to leave it off (launchctl disable), so it won't start it")
		}
	}
	return nil
}

// KillHung ends a service that runs but has stopped responding, and has
// launchd start it again at once (`launchctl kickstart -k`: kill the running
// instance, then start it). Only the stop check (as root) calls it, at most
// three times an hour (offwatch.HangRestarts).
func KillHung() error {
	_, err := launchctl("kickstart", "-k", target)
	return err
}

// LastEnd: systemd's note of why the last run ended (Linux only: see
// svcctl_linux.go); launchd and Windows' service manager keep none that
// this needs (a restart by them is told as the service ending).
func LastEnd() (why string, at time.Time) { return "", time.Time{} }
