package cli

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// The fake stealer for `aba test` runs from your Temp folder, where real ones
// do. But `aba test` runs as administrator, and Temp is yours to write to: a
// program running as you could swap that file between ABA writing it and
// starting it, and have its own code started with admin rights.
//
// So the file gets a name nobody can guess, is created fresh, is checked
// after it's written, and is kept open in a way that forbids changing,
// renaming or deleting it until it's running. And it's started the way a real
// stealer runs: without admin rights. Even a swapped file would gain nothing.

// testReader is the running fake stealer.
type testReader struct {
	Path   string
	PID    uint32
	As     string         // how it was started
	exe    string         // Path as it really is (no junction on the way): what's started
	thread windows.Handle // suspended until the service knows the reader
	gated  bool
	proc   windows.Handle
	lock   windows.Handle // keeps the file from being touched while it runs
}

// startTestReader writes a copy of this program (self) into Temp and starts
// it as `test-reader <target>`.
func startTestReader(self []byte, target string) (*testReader, error) {
	return startTestCopy(self, "test-reader", target)
}

// startTestCopy writes a copy of this program (self) into Temp and starts it
// with args: a harmless stand-in for malware, for the safe tests.
// startTestCopyEnv is startTestCopy (env: Windows' fakes need none).
func startTestCopyEnv(self []byte, env []string, args ...string) (*testReader, error) {
	return startTestCopy(self, args...)
}

func startTestCopy(self []byte, args ...string) (*testReader, error) {
	return launchCopy(self, "", false, args...)
}

func launchCopy(self []byte, sid string, gated bool, args ...string) (*testReader, error) {
	name := make([]byte, 8)
	if _, err := rand.Read(name); err != nil {
		return nil, err
	}
	dir := os.TempDir()
	var security *windows.SecurityAttributes
	if sid != "" {
		// SYSTEM's private temp is inaccessible to the desktop token. Use
		// the machine temp and grant this person read/execute only.
		root, err := windows.GetSystemWindowsDirectory()
		if err != nil {
			return nil, err
		}
		dir = filepath.Join(root, "Temp")
		user, err := windows.StringToSid(sid)
		if err != nil {
			return nil, err
		}
		sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;GRGX;;;" + user.String() + ")")
		if err != nil {
			return nil, err
		}
		security = &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	}
	path := filepath.Join(dir, "aba-test-"+hex.EncodeToString(name)+".exe")
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	// CREATE_NEW: fails if anything is already there.
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE|windows.DELETE, 0, security, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, fmt.Errorf("create %s: %w", path, err)
	}
	var made windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &made); err != nil {
		deleteByHandle(h)
		windows.CloseHandle(h)
		return nil, err
	}
	f := os.NewFile(uintptr(h), path)
	if _, err := f.Write(self); err != nil {
		deleteByHandle(h)
		f.Close()
		return nil, err
	}
	f.Close()
	// Reopen for reading, sharing only reads: from here until this handle is
	// closed the file can't be written, renamed or deleted (nor the folders
	// it's in renamed). It must be the very file just made (it was closed
	// for a moment in between: Temp could have been swapped for a junction
	// meanwhile), with what was written in it. Nothing is ever done to it
	// by its name again: it's started by its real path (no junction on the
	// way) and deleted through this handle.
	lock, err := windows.CreateFile(p, windows.GENERIC_READ|windows.DELETE, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, fmt.Errorf("reopen %s: %w", path, err)
	}
	var again windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(lock, &again); err != nil || again.VolumeSerialNumber != made.VolumeSerialNumber ||
		again.FileIndexHigh != made.FileIndexHigh || again.FileIndexLow != made.FileIndexLow || again.NumberOfLinks != 1 {
		windows.CloseHandle(lock) // (not deleted: it isn't the file ABA made)
		return nil, fmt.Errorf("%s was replaced by another program before it could be started: not running it", path)
	}
	r := &testReader{Path: path, lock: lock, gated: gated}
	check := os.NewFile(uintptr(dupHandle(lock)), path)
	got, err := io.ReadAll(io.LimitReader(check, int64(len(self))+1))
	check.Close()
	if err != nil || !bytes.Equal(got, self) {
		r.Close()
		return nil, fmt.Errorf("%s was changed by another program before it could be started: not running it", path)
	}
	real, err := finalPath(lock)
	if err != nil {
		r.Close()
		return nil, err
	}
	r.exe = real
	cmdline := syscall.EscapeArg(path)
	for _, a := range args {
		cmdline += " " + syscall.EscapeArg(a)
	}
	if sid != "" {
		if err := r.startAsProtectedUser(sid, cmdline); err != nil {
			r.Close()
			return nil, err
		}
		return r, nil
	}
	// Without admin rights, the way a real stealer runs: with the desktop's
	// own token where there is a desktop, else with this one's filtered down.
	// If neither works (unusual token setup), as we are: the file is locked
	// and verified, so that's still safe.
	var errs []string
	for _, how := range []func(string) error{r.startAsDesktop, r.startFiltered, r.startAsIs} {
		err := how(cmdline)
		if err == nil {
			return r, nil
		}
		errs = append(errs, err.Error())
	}
	r.Close()
	return nil, fmt.Errorf("start the fake stealer: %s", strings.Join(errs, "; "))
}

// dupHandle gives a second handle to the same open file, so one can be
// wrapped in an os.File (and closed by it) while the other keeps the lock.
func dupHandle(h windows.Handle) windows.Handle {
	var d windows.Handle
	cur := windows.CurrentProcess()
	if windows.DuplicateHandle(cur, h, cur, &d, 0, false, windows.DUPLICATE_SAME_ACCESS) != nil {
		return 0
	}
	return d
}

var (
	advapi32                    = windows.NewLazySystemDLL("advapi32.dll")
	procCreateRestrictedToken   = advapi32.NewProc("CreateRestrictedToken")
	procCreateProcessWithTokenW = advapi32.NewProc("CreateProcessWithTokenW")
	user32                      = windows.NewLazySystemDLL("user32.dll")
	procGetShellWindow          = user32.NewProc("GetShellWindow")
	procGetWindowThreadProcess  = user32.NewProc("GetWindowThreadProcessId")
)

// ownedByUser makes the token's user the owner of what a process running
// with it creates, and gives that user access to it. A token with the
// administrators group filtered out still names that group as default owner,
// which it may no longer be: every object the process then creates (its own
// threads included) is refused, and the program dies before it does anything.
func ownedByUser(tok windows.Token) error {
	u, err := tok.GetTokenUser()
	if err != nil {
		return err
	}
	owner := struct{ Owner *windows.SID }{u.User.Sid}
	const tokenOwner, tokenDefaultDacl = 4, 6
	if err := windows.SetTokenInformation(tok, tokenOwner, (*byte)(unsafe.Pointer(&owner)), uint32(unsafe.Sizeof(owner))); err != nil {
		return fmt.Errorf("token owner: %w", err)
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	entry := func(sid *windows.SID) windows.EXPLICIT_ACCESS {
		return windows.EXPLICIT_ACCESS{AccessPermissions: windows.GENERIC_ALL, AccessMode: windows.GRANT_ACCESS,
			Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeValue: windows.TrusteeValueFromSID(sid)}}
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{entry(u.User.Sid), entry(system)}, nil)
	if err != nil {
		return err
	}
	dacl := struct{ DefaultDacl *windows.ACL }{acl}
	if err := windows.SetTokenInformation(tok, tokenDefaultDacl, (*byte)(unsafe.Pointer(&dacl)), uint32(unsafe.Sizeof(dacl))); err != nil {
		return fmt.Errorf("token default permissions: %w", err)
	}
	return nil
}

// unelevated returns a copy of this process's token the way Windows makes
// one for a non-elevated program of an administrator: the Administrators
// group only counts for "deny", privileges are gone, integrity is medium.
func unelevated() (windows.Token, error) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(),
		windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ADJUST_DEFAULT|windows.TOKEN_ASSIGN_PRIMARY, &tok); err != nil {
		return 0, err
	}
	defer tok.Close()
	const luaToken = 0x4
	var lua windows.Token
	if r, _, e := procCreateRestrictedToken.Call(uintptr(tok), luaToken, 0, 0, 0, 0, 0, 0, uintptr(unsafe.Pointer(&lua))); r == 0 {
		return 0, fmt.Errorf("restricted token: %w", e)
	}
	if err := ownedByUser(lua); err != nil {
		lua.Close()
		return 0, err
	}
	medium, err := windows.StringToSid("S-1-16-8192") // Mandatory Label\Medium
	if err != nil {
		lua.Close()
		return 0, err
	}
	label := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: medium, Attributes: windows.SE_GROUP_INTEGRITY}}
	if err := windows.SetTokenInformation(lua, windows.TokenIntegrityLevel,
		(*byte)(unsafe.Pointer(&label)), uint32(unsafe.Sizeof(label))+windows.GetLengthSid(medium)); err != nil {
		lua.Close()
		return 0, err
	}
	return lua, nil
}

// desktopToken is a copy of the token the desktop (Explorer) runs with: what
// a program you double-click gets. Only when this process is elevated: the
// point is to shed admin rights, and using another process's token takes them.
func desktopToken() (windows.Token, error) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return 0, fmt.Errorf("not elevated: nothing to shed")
	}
	hwnd, _, _ := procGetShellWindow.Call()
	if hwnd == 0 {
		return 0, fmt.Errorf("no desktop in this session")
	}
	var pid uint32
	procGetWindowThreadProcess.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	// With UAC switched off (or signed in as the built-in Administrator) the
	// desktop itself runs with admin rights: its token sheds nothing.
	if lvl, err := procinfo.IntegrityLevel(pid); err != nil || lvl >= procinfo.IntegrityHigh {
		return 0, fmt.Errorf("the desktop runs with admin rights itself")
	}
	ph, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION, false, pid)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ph)
	var tok windows.Token
	if err := windows.OpenProcessToken(ph, windows.TOKEN_DUPLICATE, &tok); err != nil {
		return 0, err
	}
	defer tok.Close()
	var dup windows.Token
	const access = windows.TOKEN_QUERY | windows.TOKEN_ASSIGN_PRIMARY | windows.TOKEN_DUPLICATE | windows.TOKEN_ADJUST_DEFAULT | windows.TOKEN_ADJUST_SESSIONID
	if err := windows.DuplicateTokenEx(tok, access, nil, windows.SecurityImpersonation, windows.TokenPrimary, &dup); err != nil {
		return 0, err
	}
	return dup, nil
}

func (r *testReader) started(pi *windows.ProcessInformation, how string) error {
	if r.gated {
		r.thread = pi.Thread
	} else {
		windows.CloseHandle(pi.Thread)
	}
	r.proc, r.PID, r.As = pi.Process, pi.ProcessId, how
	return nil
}

func (r *testReader) startAsDesktop(cmdline string) error {
	tok, err := desktopToken()
	if err != nil {
		return err
	}
	defer tok.Close()
	app, _ := windows.UTF16PtrFromString(r.exe)
	cmd, _ := windows.UTF16PtrFromString(cmdline)
	si := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{}))}
	var pi windows.ProcessInformation
	if ok, _, e := procCreateProcessWithTokenW.Call(uintptr(tok), 0, uintptr(unsafe.Pointer(app)), uintptr(unsafe.Pointer(cmd)),
		uintptr(r.creationFlags()), 0, 0, uintptr(unsafe.Pointer(&si)), uintptr(unsafe.Pointer(&pi))); ok == 0 {
		return fmt.Errorf("with the desktop's token: %w", e)
	}
	return r.started(&pi, "with the desktop's token")
}

func (r *testReader) startFiltered(cmdline string) error {
	tok, err := unelevated()
	if err != nil {
		return err
	}
	defer tok.Close()
	app, _ := windows.UTF16PtrFromString(r.exe)
	cmd, _ := windows.UTF16PtrFromString(cmdline)
	si := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{}))}
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(tok, app, cmd, nil, nil, false, r.creationFlags(), nil, nil, &si, &pi); err != nil {
		return fmt.Errorf("with admin rights filtered out: %w", err)
	}
	return r.started(&pi, "with admin rights filtered out")
}

func (r *testReader) startAsIs(cmdline string) error {
	app, _ := windows.UTF16PtrFromString(r.exe)
	cmd, _ := windows.UTF16PtrFromString(cmdline)
	si := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{}))}
	var pi windows.ProcessInformation
	if err := windows.CreateProcess(app, cmd, nil, nil, false, r.creationFlags(), nil, nil, &si, &pi); err != nil {
		return err
	}
	return r.started(&pi, "as started")
}

// Close ends the fake stealer (if it's still there) and deletes its file,
// through the handle that held it: never by name (Temp is the person's: a
// junction there could send a delete by name to any file at all).
func (r *testReader) Close() {
	if r.thread != 0 {
		windows.CloseHandle(r.thread)
		r.thread = 0
	}
	if r.proc != 0 {
		windows.TerminateProcess(r.proc, 0)
		windows.WaitForSingleObject(r.proc, 5000)
		windows.CloseHandle(r.proc)
		r.proc = 0
	}
	if r.lock != 0 {
		for i := 0; i < 20; i++ { // the file can stay in use a moment after the process ends
			if deleteByHandle(r.lock) == nil {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
		windows.CloseHandle(r.lock)
		r.lock = 0
	}
}

// deleteByHandle deletes the file open as h (with DELETE access); its name
// goes at once.
func deleteByHandle(h windows.Handle) error {
	ex := uint32(windows.FILE_DISPOSITION_DELETE | windows.FILE_DISPOSITION_POSIX_SEMANTICS | windows.FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE)
	err := windows.SetFileInformationByHandle(h, windows.FileDispositionInfoEx, (*byte)(unsafe.Pointer(&ex)), 4)
	if err == nil {
		return nil
	}
	del := byte(1) // FILE_DISPOSITION_INFO (volumes without POSIX deletes)
	return windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, &del, 1)
}

// finalPath is where the file open as h really is (junctions resolved), as
// a plain C:\… path.
func finalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0) // FILE_NAME_NORMALIZED, VOLUME_NAME_DOS
	if err != nil {
		return "", err
	}
	if int(n) >= len(buf) {
		return "", fmt.Errorf("path too long")
	}
	p := windows.UTF16ToString(buf[:n])
	switch {
	case strings.HasPrefix(p, `\\?\UNC\`):
		return "", fmt.Errorf("%s is on a network share: not running it from there", p)
	case strings.HasPrefix(p, `\\?\`):
		p = p[4:]
	}
	return p, nil
}
