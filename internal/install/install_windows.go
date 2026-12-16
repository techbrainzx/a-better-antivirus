package install

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/people"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/sysenv"
	"github.com/vulnix0x4/a-better-antivirus/internal/winsec"
)

// CurrentUser is the person being protected: the person at this computer,
// not an administrator whose password was typed for them (see package
// people).
func CurrentUser() (config.UserInfo, error) { return people.Current() }

// removeOldVersions run right after the first check: clearing away what earlier
// generations of ABA left behind.
func removeOldVersions() []Step {
	return []Step{{Name: "Cleaning up older versions", Soft: true, Run: migrateLegacy}}
}

// detectionSteps switch on what Windows needs to notice a bait being read:
// the "File System" audit policy (and remember how it was, for uninstall).
func detectionSteps() []Step {
	return []Step{{Name: "Turning on Windows file auditing", Run: func() (string, error) {
		err := config.UpdateState(func(st *config.State) error {
			if st.AuditOriginal == nil {
				cur, err := winsec.FileSystemAudit()
				if err != nil {
					return err
				}
				st.AuditOriginal = &cur
			}
			return nil
		})
		if err != nil {
			return "", err
		}
		_, err = winsec.EnsureFileSystemAudit()
		return "how ABA sees who opens a bait", err
	}}}
}

// restoreSteps undo detectionSteps on uninstall, and take the flight
// recorder's audit rules off the folders of your real data.
func restoreSteps() []Step {
	steps := []Step{{Name: "Restoring Windows audit settings", Soft: true, Run: func() (string, error) {
		st, err := config.LoadState()
		if err != nil || st.AuditOriginal == nil {
			return "left as is", nil
		}
		return "", winsec.SetFileSystemAudit(*st.AuditOriginal)
	}}, {Name: "Removing the flight recorder's audit rules", Soft: true, Run: func() (string, error) {
		st, err := config.LoadState()
		if err != nil {
			return "", err
		}
		return ClearRecorderRules(st)
	}}}
	steps = append(steps, Step{Name: "Removing the Discord watch's audit rules", Soft: true, Run: func() (string, error) {
		st, err := config.LoadState()
		if err != nil {
			return "", err
		}
		return ClearClientRules(st)
	}})
	return steps
}

// ClearClientRules takes ABA's audit rule off the Discord modules folders it
// put one on (only that rule: see winsec.ClearClientAudit), each as its own
// person's folder (see baits.HoldDir).
func ClearClientRules(st *config.State) (string, error) {
	people := []config.UserInfo{}
	if cfg, err := config.LoadConfig(); err == nil {
		people = append(people, cfg.User)
	}
	for _, u := range st.BaitOwners {
		people = append(people, u)
	}
	n, failed := 0, 0
	var first error
	for _, d := range st.ClientDirs {
		if err := baits.OnHeldDir(baits.DirOwner(d, people), d.Path, winsec.ClearClientAudit); err != nil {
			if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
				continue // gone with its Discord version
			}
			failed++
			if first == nil {
				first = fmt.Errorf("%s: %w", d.Path, err)
			}
			continue
		}
		n++
	}
	if first != nil {
		return fmt.Sprintf("%d folder(s) done, %d not", n, failed), first
	}
	return fmt.Sprintf("%d folder(s)", n), nil
}

// ClearRecorderRules takes the flight recorder's audit rule off dirs (and
// only that rule: see winsec.ClearRecorderAudit).
func ClearRecorderRules(st *config.State) (string, error) {
	n, failed := 0, 0
	var first error
	var u config.UserInfo // whose folders these are (see baits.HoldDir)
	if cfg, err := config.LoadConfig(); err == nil {
		u = cfg.User
	}
	for _, d := range st.RecorderDirs {
		owner := st.RecorderOwner(d, u)
		if err := baits.OnHeldDir(owner, d, winsec.ClearRecorderAudit); err != nil {
			if baits.RecorderDirGone(owner, d, err) {
				continue
			}
			failed++
			if first == nil {
				first = fmt.Errorf("%s: %w", d, err)
			}
			continue
		}
		n++
	}
	if first != nil {
		return fmt.Sprintf("%d folder(s) done, %d not", n, failed), first
	}
	return fmt.Sprintf("%d folder(s)", n), nil
}

// deleteProgramFiles removes the install folder on uninstall, including the
// program that's doing the uninstalling.
//
// Every ABA program still running from the folder is ended first, old copies
// an update renamed (aba.exe.old-<n>) included: one left running keeps its
// file, and with it the folder (test run 3, B16). Spared: this program, the
// programs that started it (a terminal's aba.exe that asked for
// administrator rights waits for this one) and the app that asked for this
// uninstall (see SpareCallingApp). Then everything that can be deleted is;
// what's still in use is renamed to a name of its own (see leftoverName) and
// deleted by a helper once it's free, or at the next restart.
func deleteProgramFiles() (string, error) {
	dir := paths.InstallDir()
	self, _ := os.Executable()
	selfIn := paths.Under(self, dir)
	if n := stopProgramsIn(dir); n > 0 {
		time.Sleep(300 * time.Millisecond) // (their files close as they go)
	}
	left, dirs, stuck := clearDir(dir, time.Now())
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return "", nil
	}
	// If the helper doesn't get to it: at the next restart. By the names of
	// their own only, never a name a new install would use; a folder goes
	// only if it's empty by then.
	for _, p := range left {
		deleteAtRestart(p)
	}
	for _, d := range dirs {
		deleteAtRestart(d)
	}
	var note string
	switch {
	case len(left) == 0:
	case finishAfterExit(dir, left, dirs) != nil:
		note = "some files were in use; they'll be deleted at the next restart"
	case selfIn:
		note = "finishes after this window closes"
	default:
		note = "some files were in use; they'll be deleted once they're closed, or at the next restart"
	}
	if len(stuck) > 0 {
		return note, fmt.Errorf("left in place (in use): %s", strings.Join(stuck, ", "))
	}
	return note, nil
}

// stopProgramsIn ends the processes running a program from dir (see
// deleteProgramFiles for which are spared) and waits a moment for them to
// go. It says how many it ended.
//
// It's safe against process IDs being reused: what's checked (the program's
// path, the start time the snapshot saw) is read through a handle to the
// process, and the same handle ends it. A process ID isn't given to another
// process while a handle to it is open.
func stopProgramsIn(dir string) int {
	snap, err := procinfo.Snapshot()
	if err != nil {
		return 0
	}
	own := uint32(os.Getpid())
	spare := map[uint32]bool{own: true}
	for _, pid := range ancestors(snap, own) {
		spare[pid] = true
	}
	if sparedApp != 0 {
		spare[sparedApp] = true
	}
	var ended []windows.Handle
	for pid, e := range snap {
		if spare[pid] || pid == 0 || pid == 4 {
			continue
		}
		h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
		if err != nil {
			continue
		}
		img, ok := imageOf(h)
		if !ok || !paths.Under(img, dir) || startOf(h) != e.CreateTime || windows.TerminateProcess(h, 1) != nil {
			windows.CloseHandle(h)
			continue
		}
		ended = append(ended, h)
	}
	for _, h := range ended {
		windows.WaitForSingleObject(h, 3000)
		windows.CloseHandle(h)
	}
	return len(ended)
}

// ancestors are the processes that started pid, its parent first, as far as
// the snapshot tells (a parent always started before its child: an earlier
// process given the same ID since isn't one).
func ancestors(snap map[uint32]procinfo.Entry, pid uint32) []uint32 {
	var out []uint32
	seen := map[uint32]bool{pid: true}
	cur, ok := snap[pid]
	for i := 0; ok && i < 64; i++ {
		p, found := snap[cur.PPID]
		if !found || seen[p.PID] || p.CreateTime == 0 || cur.CreateTime == 0 || p.CreateTime > cur.CreateTime {
			break
		}
		seen[p.PID] = true
		out = append(out, p.PID)
		cur = p
	}
	return out
}

// imageOf is the program process h runs (its path), read through h.
func imageOf(h windows.Handle) (string, bool) {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return "", false
	}
	return windows.UTF16ToString(buf[:n]), true
}

// startOf is when process h started (procinfo.CreateTime's form), 0 if it
// can't be told.
func startOf(h windows.Handle) int64 {
	var c, e, k, u windows.Filetime
	if windows.GetProcessTimes(h, &c, &e, &k, &u) != nil {
		return 0
	}
	return int64(c.HighDateTime)<<32 | int64(c.LowDateTime)
}

// clearDir deletes what's in dir, and dir. A file still in use is renamed to
// a name of its own (leftoverName): whatever deletes it later deletes that
// name and can't hit a file a new install puts in the folder. It returns
// those files (left), the folders still there, deepest first and dir last,
// and the files that couldn't even be renamed (stuck: left as they are).
// Links and junctions inside are deleted, never followed.
func clearDir(dir string, now time.Time) (left, dirs, stuck []string) {
	var all []string // each folder before what's in it
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil && d != nil && d.IsDir() {
			return fs.SkipDir // (a folder it couldn't list: listed already)
		}
		all = append(all, p)
		return nil
	})
	for i := len(all) - 1; i >= 0; i-- {
		p := all[i]
		fi, err := os.Lstat(p)
		if err != nil {
			continue // gone already
		}
		if fi.IsDir() {
			if os.Remove(p) != nil { // (only an empty folder)
				dirs = append(dirs, p)
			}
			continue
		}
		if os.Remove(p) == nil {
			continue
		}
		to := leftoverName(p, now)
		if to == p {
			left = append(left, p)
			continue
		}
		renamed := false
		for try := 0; try < 3 && !renamed; try++ {
			if try > 0 {
				time.Sleep(200 * time.Millisecond) // (a scanner having a look, say)
			}
			renamed = os.Rename(p, to) == nil
		}
		switch {
		case !renamed:
			stuck = append(stuck, p)
		case os.Remove(to) != nil:
			left = append(left, to)
		}
	}
	return left, dirs, stuck
}

// finishAfterExit starts the helper that deletes files (the leftovers of
// clearDir) once nothing has them open any more, then the folders in dirs
// left empty (see afterExitCmdLine). A program can't delete its own file, so
// a hidden cmd.exe does it after this one exits.
func finishAfterExit(dir string, files, dirs []string) error {
	line, err := afterExitCmdLine(dir, paths.CLIExe, files, dirs)
	if err != nil {
		return err
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	cmd := exec.Command(filepath.Join(sys, "cmd.exe"))
	// cmd.exe has its own quoting rules, so the command line is given as is:
	// Go's usual escaping (\") would hand del a path it can't find.
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
		CmdLine:       line,
	}
	cmd.Dir = sys // not the folder being deleted
	if err := cmd.Start(); err != nil {
		return err
	}
	cmd.Process.Release()
	return nil
}

// stopPendingDeletes ends the helpers an earlier uninstall left deleting dir
// (this version's or an older one's: see isPendingDelete), before a new
// install puts its files there. It says how many it ended.
func stopPendingDeletes(dir string) int {
	snap, err := procinfo.Snapshot()
	if err != nil {
		return 0
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return 0
	}
	cmdExe := filepath.Join(sys, "cmd.exe")
	var ended []windows.Handle
	for pid, e := range snap {
		if !strings.EqualFold(e.Exe, "cmd.exe") {
			continue
		}
		// The handle keeps the process ID this process's while it's checked
		// and ended (see stopProgramsIn).
		h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
		if err != nil {
			continue
		}
		img, ok := imageOf(h)
		line, err := procinfo.CommandLine(pid)
		if !ok || !paths.Same(img, cmdExe) || err != nil || !isPendingDelete(line, dir) || windows.TerminateProcess(h, 1) != nil {
			windows.CloseHandle(h)
			continue
		}
		ended = append(ended, h)
	}
	for _, h := range ended {
		windows.WaitForSingleObject(h, 3000)
		windows.CloseHandle(h)
	}
	return len(ended)
}

// deleteAtRestart has Windows delete p when the PC next starts (a folder:
// if it's empty by then).
func deleteAtRestart(p string) {
	from, err := windows.UTF16PtrFromString(p)
	if err == nil {
		windows.MoveFileEx(from, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
	}
}

// scheduleDelete deletes p now, or at the next restart if it's still in use.
func scheduleDelete(p string) {
	if os.Remove(p) == nil {
		return
	}
	deleteAtRestart(p)
}

func migrateLegacy() (string, error) {
	var notes, did []string
	// An uninstall shortly before may still be deleting the program folder
	// (see finishAfterExit; older versions' helper deleted everything in it,
	// a new install's files too: test run 3, B16). Before any file goes in.
	if stopPendingDeletes(paths.InstallDir()) > 0 {
		notes = append(notes, "stopped the clean-up of an earlier uninstall")
	}
	for _, tn := range []string{`\Honeypot\Responder`, `\Honeypot\Notify`} {
		cmd := exec.Command("schtasks.exe", "/Delete", "/TN", tn, "/F")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		if cmd.Run() == nil {
			did = append(did, "task "+tn)
		}
	}
	exec.Command("schtasks.exe", "/Delete", "/TN", `\Honeypot`, "/F").Run()
	legacy := filepath.Join(sysenv.Machine().Defaults().ProgramFiles, "Honeypot")
	if _, err := os.Stat(legacy); err == nil {
		if err := os.RemoveAll(legacy); err == nil {
			did = append(did, legacy)
		}
	}
	if len(did) > 0 {
		notes = append(notes, "removed "+strings.Join(did, ", ")+" (its baits are adopted)")
	}
	if len(notes) == 0 {
		return "nothing to clean up", nil
	}
	return strings.Join(notes, "; "), nil
}

// ---- PATH ----

const envKey = `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`

func AddToPath(dir string) error      { return editPath(dir, true) }
func RemoveFromPath(dir string) error { return editPath(dir, false) }

func editPath(dir string, add bool) error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, envKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	cur, typ, err := k.GetStringValue("Path")
	if err != nil {
		return err
	}
	var parts []string
	found := false
	for _, p := range strings.Split(cur, ";") {
		if p == "" {
			continue
		}
		if paths.Same(strings.TrimRight(p, `\`), strings.TrimRight(dir, `\`)) {
			found = true
			if !add {
				continue
			}
		}
		parts = append(parts, p)
	}
	if add && found || !add && !found {
		return nil
	}
	if add {
		parts = append(parts, dir)
	}
	val := strings.Join(parts, ";")
	if typ == registry.EXPAND_SZ {
		err = k.SetExpandStringValue("Path", val)
	} else {
		err = k.SetStringValue("Path", val)
	}
	if err != nil {
		return err
	}
	broadcastEnvChange()
	return nil
}

func broadcastEnvChange() {
	user32 := windows.NewLazySystemDLL("user32.dll")
	p := user32.NewProc("SendMessageTimeoutW")
	env, _ := windows.UTF16PtrFromString("Environment")
	var res uintptr
	const hwndBroadcast, wmSettingChange, smtoAbortIfHung = 0xffff, 0x1A, 0x2
	p.Call(hwndBroadcast, wmSettingChange, 0, uintptr(unsafe.Pointer(env)), smtoAbortIfHung, 3000, uintptr(unsafe.Pointer(&res)))
}

// permissionSteps run once the service is started: whatever the person at
// the screen has to allow for it to protect (on macOS, Full Disk Access).
// Nothing on Windows.
func permissionSteps() []Step { return nil }

// labelSteps: no security policy here that cares about the program's label.
func labelSteps() []Step { return nil }

// LabelProgramFiles runs after an update put new program files in place:
// nothing to label here.
func LabelProgramFiles() (string, error) { return "", nil }

// tidyAfterData: the data folder has nothing around it of ABA's to remove.
func tidyAfterData() {}
