package paths

// Where ABA lives on Linux. The names are the neutral ones the Windows install
// uses ("File Access Monitor"), in the places Linux keeps such things: all of
// them belong to root, so nothing running as you can change the program the
// service runs or read what it knows.

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

const (
	CLIExe     = "aba"     // what people type; /usr/local/bin/aba links to it
	ServiceExe = "famsvc"  // identical copy the service runs from
	AppExe     = "aba-app" // installed desktop executable

	// AppOffName, in the program folder, says the app was left out on
	// purpose (ABA_NO_APP=1 at install): updates don't bring it back.
	AppOffName = "aba-app.off"

	// Linux file systems tell File.txt and file.txt apart.
	foldCase = false
)

// InstallDir holds the program. Only root can write there, so the root
// service can never be made to run someone else's code.
func InstallDir() string { return "/usr/local/lib/file-access-monitor" }

func installedApp() string { return filepath.Join(InstallDir(), AppExe) }

// AppOffFile marks an install that was asked to leave the app out.
func AppOffFile() string { return filepath.Join(InstallDir(), AppOffName) }

func ScreenReaderFile() string { return filepath.Join(InstallDir(), "screen-reader.on") }

// AppDesktopEntry is the app's entry in the desktop's list of applications,
// and AppIcon its icon (both root's, beside the program in /usr/local).
func AppDesktopEntry() string { return "/usr/local/share/applications/aba.desktop" }
func AppIcon() string         { return "/usr/local/share/icons/hicolor/256x256/apps/aba.png" }

// AppSocketDir holds the service's socket for the desktop app (root's;
// docs/app-unix.md).
func AppSocketDir() string { return "/run/file-access-monitor-app" }

// AppGrantProgram locates the administrative helper for uninstall.
func AppGrantProgram() string { return filepath.Join(InstallDir(), "aba-grant") }

// AppConfirmProgram is what the app runs through pkexec for one action that
// needs an administrator's password each time (S02): its polkit prompt
// shows the service's words for that action.
func AppConfirmProgram() string { return filepath.Join(InstallDir(), "aba-confirm") }

// PolkitAction is ABA's entry in polkit's list of actions: what the
// administrator prompt says when the app (or a popup's answer) runs aba
// through pkexec. polkit reads only /usr/share/polkit-1/actions.
func PolkitAction() string { return "/usr/share/polkit-1/actions/com.fileaccessmonitor.aba.policy" }

// PackagedApp is where the .deb and .rpm put the app; `aba install` copies
// it into the program folder.
func PackagedApp() string { return "/usr/lib/a-better-antivirus/aba-app" }

// DataDir holds config, state, alerts and the log. Only root can read them:
// they list every bait and every program you trusted, which is exactly what a
// stealer would like to know. What `aba` shows without root comes from
// PublicStatusFile.
func DataDir() string { return "/var/lib/file-access-monitor" }

// RunDir holds what only matters until the next restart of the machine: which
// control group each frozen process came from.
func RunDir() string { return "/run/file-access-monitor" }

// Long has nothing to expand: there are no 8.3 short names here.
func Long(p string) string { return p }

// LongName, Spellings, RememberShort: no short names here (see shortnames.go).
func LongName(p string) string      { return p }
func Spellings(dir string) []string { return []string{dir} }
func RememberShort(...string)       {}

// FileID identifies the file at p whatever name it's reached by (two hard
// links to one file have the same ID): its device and inode. It doesn't open
// the file and doesn't follow a symbolic link at p.
func FileID(p string) (string, bool) {
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		return "", false
	}
	return FileIDOf(uint64(st.Dev), uint64(st.Ino)), true
}

// FileIDOf is a device and inode in FileID's spelling.
func FileIDOf(dev, ino uint64) string { return fmt.Sprintf("%x:%x", dev, ino) }

// LegacyDNSFile is removed when the service stops.
const LegacyDNSFile = "/run/systemd/resolved.conf.d/aba-netshield.conf"

// OpenRegular opens the ordinary file at p for reading, and nothing else:
// not a device, a pipe or a socket, wherever links on the way lead. ABA runs
// as root, and a name in your folders can be made to lead to /dev/watchdog
// (opening it restarts some machines) or to a pipe that never answers. The
// file is looked at first without being opened (O_PATH), and only then
// opened, through that very handle.
func OpenRegular(p string) (*os.File, error) {
	h, err := unix.Open(p, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: p, Err: err}
	}
	defer unix.Close(h)
	var st unix.Stat_t
	if err := unix.Fstat(h, &st); err != nil {
		return nil, &os.PathError{Op: "stat", Path: p, Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, &os.PathError{Op: "open", Path: p, Err: errNotRegular}
	}
	fd, err := unix.Open("/proc/self/fd/"+strconv.Itoa(h), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: p, Err: err}
	}
	return os.NewFile(uintptr(fd), p), nil
}
