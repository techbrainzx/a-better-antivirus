package paths

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/sysenv"
)

const (
	installDirName = "File Access Monitor"
	dataDirName    = "FileAccessMonitor"

	CLIExe     = "aba.exe"     // what users type; on PATH
	ServiceExe = "famsvc.exe"  // identical copy the service runs from
	AppExe     = "aba-app.exe" // installed desktop executable

	// AppOffName, in the program folder, says the app was left out on
	// purpose (install.ps1 with ABA_NO_APP), so updates don't bring it back.
	// Next to an aba.exe that runs `aba install`, it asks for that.
	AppOffName = "aba-app.off"

	// Windows compares file names ignoring case.
	foldCase = true
)

// InstallDir is admin-write-only (Program Files), so the SYSTEM service can
// never be made to run attacker-controlled code.
func InstallDir() string {
	return filepath.Join(programFiles(), installDirName)
}

// DataDir holds config, state, alerts and logs. Only SYSTEM and
// Administrators can get in: it lists every bait and every program you
// trusted, which is exactly what a stealer would like to read. What `aba`
// shows without admin rights comes from PublicStatusFile.
//
// ProgramData comes from the machine's settings, never the environment: a
// person's own variables (HKCU\Environment) go along into what they start
// as administrator, and into the app the service starts for them (see
// package sysenv).
func DataDir() string {
	return filepath.Join(sysenv.Machine().Defaults().ProgramData, dataDirName)
}

// InstalledDataDir is where an installed ABA keeps its data on this PC,
// whatever a test pointed DataDir at.
func InstalledDataDir() string {
	return filepath.Join(sysenv.Installed().Defaults().ProgramData, dataDirName)
}

// InstalledPrograms are the installed ABA's programs on this PC (service,
// CLI, app), whatever a test pointed InstallDir at.
func InstalledPrograms() []string {
	d := filepath.Join(sysenv.Installed().Defaults().ProgramFiles, installDirName)
	return []string{filepath.Join(d, ServiceExe), filepath.Join(d, CLIExe), filepath.Join(d, AppExe)}
}

func installedApp() string { return filepath.Join(InstallDir(), AppExe) }

// AppOffFile marks an install that was asked to leave the app out.
func AppOffFile() string { return filepath.Join(InstallDir(), AppOffName) }

// programFiles is the machine's (native) Program Files folder, from HKLM,
// never the environment (see DataDir), nor SHGetKnownFolderPath (it never
// returns on the app's main thread).
func programFiles() string { return sysenv.Machine().Defaults().ProgramFiles }

// Long expands 8.3 short names (C:\Users\JOHNSM~1 -> C:\Users\johnsmith) so
// the same file always compares equal. It only queries directory entries,
// never file contents, so it's safe to call on baits. Paths that don't exist
// are returned unchanged.
//
// The path may come from an audit event, named by whatever opened the
// file: only a plain path on a local drive is expanded (never another
// computer's, a device's or a stream's: asking about it would make Windows
// go there), and not for more than a moment.
func Long(p string) string {
	if !strings.Contains(p, "~") || !plainDrivePath(p) {
		return p
	}
	u, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return p
	}
	ch := make(chan string, 1)
	go func() {
		buf := make([]uint16, windows.MAX_LONG_PATH)
		n, err := windows.GetLongPathName(u, &buf[0], uint32(len(buf)))
		if err != nil || n == 0 || int(n) > len(buf) {
			ch <- p
			return
		}
		ch <- windows.UTF16ToString(buf[:n])
	}()
	select {
	case l := <-ch:
		return l
	case <-time.After(longWait):
		return p
	}
}

const longWait = time.Second

// LongName is p with every short (8.3) name in it spelled out, as Long, and
// also when the file itself is gone by now: its folders are spelled out one
// at a time, and its own short name is looked up among those RememberShort
// noted (shortnames.go). Only directory entries are asked about, never a
// file's contents: safe on baits and real stores.
func LongName(p string) string {
	if !strings.Contains(p, "~") || !plainDrivePath(p) {
		return p
	}
	return longName(p, Long, remembered.get)
}

// Spellings is every way of naming the folder dir with short names in any
// of its parts (the long form first; at most a few): for a watch that
// compares names as reported, with no time to ask the disk each time.
func Spellings(dir string) []string {
	l := Long(dir)
	if !plainDrivePath(l) {
		return []string{dir}
	}
	return spellings(l, shortPart)
}

// RememberShort notes the short names along each path (files and folders
// ABA watches), so that LongName knows them once they're gone.
func RememberShort(ps ...string) {
	for _, p := range ps {
		if l := Long(p); plainDrivePath(l) {
			remembered.remember(l, shortPart)
		}
	}
}

// shortPart is the short name of prefix's last part ("" when it has none,
// or it can't be told).
func shortPart(prefix string) string {
	u, err := windows.UTF16PtrFromString(prefix)
	if err != nil {
		return ""
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetShortPathName(u, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || int(n) > len(buf) {
		return ""
	}
	sh := windows.UTF16ToString(buf[:n])
	return sh[strings.LastIndexByte(sh, '\\')+1:]
}

// plainDrivePath: "C:\…" on a local (or optical) drive, with no stream
// (":") in it.
func plainDrivePath(p string) bool {
	if len(p) < 4 || p[1] != ':' || p[2] != '\\' || strings.Contains(p[2:], ":") {
		return false
	}
	r, err := windows.UTF16PtrFromString(p[:3])
	if err != nil {
		return false
	}
	switch windows.GetDriveType(r) {
	case windows.DRIVE_FIXED, windows.DRIVE_REMOVABLE, windows.DRIVE_CDROM:
		return true
	}
	return false
}

// FileID identifies the file at p whatever name it's reached by (two hard
// links to one file have the same ID). It asks only for the file's
// attributes: nothing is read, no audit event, no oplock broken.
func FileID(p string) (string, bool) {
	u, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return "", false
	}
	h, err := windows.CreateFile(u, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", false
	}
	defer windows.CloseHandle(h)
	var fi windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &fi) != nil {
		return "", false
	}
	const hexd = "0123456789abcdef"
	b := make([]byte, 0, 24)
	for _, v := range []uint32{fi.VolumeSerialNumber, fi.FileIndexHigh, fi.FileIndexLow} {
		for sh := 28; sh >= 0; sh -= 4 {
			b = append(b, hexd[(v>>uint(sh))&0xf])
		}
	}
	return string(b), true
}

// OpenRegular opens the ordinary file at p for reading (not a folder or a
// device). (Linux and macOS take care that links can't lead it to one.)
func OpenRegular(p string) (*os.File, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, &os.PathError{Op: "open", Path: p, Err: errNotRegular}
	}
	return f, nil
}

var procOpenFileById = windows.NewLazySystemDLL("kernel32.dll").NewProc("OpenFileById")

// WhereIs finds the file with ID id (see FileID) on the drive of near (a path
// on the same volume), wherever it's named now. exists is false when no file
// has that ID any more (it was deleted for good). Like FileID it asks for
// attributes only: nothing is read, no audit event, no oplock broken.
func WhereIs(id, near string) (where string, exists bool, err error) {
	if len(id) != 24 || len(near) < 3 || near[1] != ':' {
		return "", false, errors.New("not a file ID or a path on a drive")
	}
	var parts [3]uint32
	for i := range parts {
		v, perr := strconv.ParseUint(id[i*8:i*8+8], 16, 32)
		if perr != nil {
			return "", false, perr
		}
		parts[i] = uint32(v)
	}
	root, err := windows.UTF16PtrFromString(near[:3])
	if err != nil {
		return "", false, err
	}
	vol, err := windows.CreateFile(root, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", false, err
	}
	defer windows.CloseHandle(vol)
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(vol, &fi); err != nil {
		return "", false, err
	}
	if fi.VolumeSerialNumber != parts[0] {
		return "", false, errors.New("the file ID is of another drive")
	}
	desc := struct {
		size uint32
		typ  uint32 // FileIdType
		id   int64
		_    int64 // the rest of the union (128-bit IDs)
	}{size: 24, id: int64(parts[1])<<32 | int64(parts[2])}
	r, _, e := procOpenFileById.Call(uintptr(vol), uintptr(unsafe.Pointer(&desc)), windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, 0, windows.FILE_FLAG_BACKUP_SEMANTICS)
	h := windows.Handle(r)
	if h == windows.InvalidHandle {
		if e == windows.ERROR_FILE_NOT_FOUND || e == windows.ERROR_INVALID_PARAMETER || e == windows.ERROR_PATH_NOT_FOUND {
			return "", false, nil
		}
		return "", false, e
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 1024)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err != nil {
		return "", true, err
	}
	return strings.TrimPrefix(windows.UTF16ToString(buf[:n]), `\\?\`), true, nil
}

func AppWebViewRoot() string {
	return filepath.Join(sysenv.Machine().Defaults().ProgramData, dataDirName+"-webview")
}

// ScreenReaderFile is Linux only (screen readers reach ABA's window here
// as they do any app's): "".
func ScreenReaderFile() string { return "" }
