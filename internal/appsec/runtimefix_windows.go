package appsec

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// RepairRuntime puts the normal Windows permissions back on the WebView2
// runtime's own folder (<Program Files>\Microsoft\EdgeWebView, from HKLM:
// it takes no path), as `takeown /A` and `icacls /reset` would: every file
// and folder in it owned by Administrators (or left with the trusted owner
// it has) and given just what it inherits. It never follows a link or
// junction (it changes nothing if it finds one), and works through handles
// opened one name at a time, so nothing swapped meanwhile can send it
// elsewhere. Then it checks the runtime the way the app does
// (ResolveRuntime), and that its files are signed by Microsoft: they were
// writable, so they may have been swapped (KindTampered).
//
// It needs SYSTEM or an elevated administrator (it uses the backup,
// restore and take-ownership privileges, on its own thread only).
func RepairRuntime() (RepairReport, error) {
	dir, roots, err := registeredRuntime()
	if err != nil {
		return RepairReport{}, err
	}
	root, err := RepairRoot(dir, roots)
	if err != nil {
		return RepairReport{}, &RuntimeError{Kind: KindPlace, Path: dir, Err: err}
	}
	rep := RepairReport{Root: root}
	// The folders above it are Windows' (Program Files and its Microsoft
	// folder): never touched here, so they must already be right.
	pf := runtimeRoot(dir, roots)
	for _, p := range []string{pf, pf + `\Microsoft`} {
		if err := CheckAdminOnly(p); err != nil {
			re := &RuntimeError{Kind: classifyCheck(p, root, err), Path: p, Err: fmt.Errorf("%w: %w", ErrUntrustedRuntime, err)}
			if re.Kind == KindPermissionsAbove && strings.EqualFold(p, aboveRoot(root)) {
				re.Root = p
			}
			return rep, re
		}
	}
	// From here on the files are suspect until their signatures check out,
	// whatever happens to this repair.
	MarkRuntimeSuspect(dir)
	err = withRepairPrivileges(func(tok windows.Token) error {
		fsys := &winRepairFS{tok: tok}
		defer fsys.closeAll()
		var err error
		rep, err = repairTree(fsys, root)
		return err
	})
	if err != nil {
		var re *RuntimeError
		if errors.As(err, &re) {
			return rep, err
		}
		return rep, &RuntimeError{Kind: KindPermissions, Root: root, Err: err}
	}
	if err := checkRuntime(dir, roots); err != nil {
		return rep, err
	}
	if err := VerifyRuntimeFiles(dir); err != nil {
		return rep, err
	}
	ClearRuntimeSuspect()
	return rep, nil
}

// ResolveRuntimeVerified is ResolveRuntime and, when the runtime's files
// were found writable before (MarkRuntimeSuspect), the signature check
// too, until it passes once.
func ResolveRuntimeVerified() (string, error) {
	dir, err := ResolveRuntime()
	if err != nil || !runtimeSuspect() {
		return dir, err
	}
	if err := VerifyRuntimeFiles(dir); err != nil {
		return "", err
	}
	ClearRuntimeSuspect()
	return dir, nil
}

// VerifyRuntimeFiles checks that the runtime's files that matter are
// signed by Microsoft: msedgewebview2.exe (the browser), msedge.dll (its
// engine), msedge_elf.dll where it is, and EmbeddedBrowserWebView.dll (which
// the app loads into itself), for every processor kind the runtime has.
func VerifyRuntimeFiles(dir string) error {
	must := []string{dir + `\msedgewebview2.exe`, dir + `\msedge.dll`, dir + `\EBWebView\` + ebArch() + `\EmbeddedBrowserWebView.dll`}
	may := []string{dir + `\msedge_elf.dll`}
	for _, a := range []string{"x64", "x86", "arm64"} {
		if a != ebArch() {
			may = append(may, dir+`\EBWebView\`+a+`\EmbeddedBrowserWebView.dll`)
		}
	}
	check := func(p string) error {
		if err := provenance.VerifyMicrosoft(p); err != nil {
			return &RuntimeError{Kind: KindTampered, Path: p, Err: fmt.Errorf("%s: not signed by Microsoft: %w", p, err)}
		}
		return nil
	}
	for _, p := range must {
		if _, err := os.Lstat(p); err != nil {
			return &RuntimeError{Kind: KindMissing, Path: p, Err: err}
		}
		if err := check(p); err != nil {
			return err
		}
	}
	for _, p := range may {
		if _, err := os.Lstat(p); err != nil {
			continue
		}
		if err := check(p); err != nil {
			return err
		}
	}
	return nil
}

// The mark that the runtime's files were writable (in the app's admin-only
// folder): until their signatures check out, the app doesn't use them.
func suspectFile() string { return filepath.Join(paths.AppDir(), "webview2-verify") }

// MarkRuntimeSuspect notes that the runtime in dir was found writable by
// others (administrators only: the app's folder is theirs).
func MarkRuntimeSuspect(dir string) {
	if _, err := PrepareAppDir(); err == nil {
		os.WriteFile(suspectFile(), []byte(dir+"\n"), 0o600)
	}
}

// ClearRuntimeSuspect: the signatures checked out.
func ClearRuntimeSuspect() { os.Remove(suspectFile()) }

func runtimeSuspect() bool {
	_, err := os.Lstat(suspectFile())
	return err == nil
}

// RepairResult is what the service's repair says to whoever asked for it
// (the app, `aba doctor`), in the app's admin-only folder.
type RepairResult struct {
	At      time.Time   `json:"at"`
	OK      bool        `json:"ok"`
	Kind    RuntimeKind `json:"kind,omitempty"`
	Path    string      `json:"path,omitempty"`
	Error   string      `json:"error,omitempty"`
	Checked int         `json:"checked"`
	Changed int         `json:"changed"`
	// Limited: asked again too soon; nothing was done.
	Limited bool `json:"limited,omitempty"`
}

// Err is the result as an error (nil when it worked).
func (r RepairResult) Err() error {
	if r.OK {
		return nil
	}
	kind := r.Kind
	if kind == "" {
		kind = KindOther
	}
	return &RuntimeError{Kind: kind, Path: r.Path, Err: errors.New(r.Error)}
}

// ResultFor is the result of a repair that ended with rep and err.
func ResultFor(rep RepairReport, err error) RepairResult {
	r := RepairResult{At: time.Now(), OK: err == nil, Checked: rep.Checked, Changed: len(rep.Changed)}
	if err != nil {
		re := AsRuntimeError(err)
		r.Kind, r.Path, r.Error = re.Kind, re.Path, err.Error()
	}
	return r
}

func resultFile() string { return filepath.Join(paths.AppDir(), "webview2-repair.json") }

// WriteRepairResult leaves r for whoever asked (the service does).
func WriteRepairResult(r RepairResult) error {
	if _, err := PrepareAppDir(); err != nil {
		return err
	}
	b, _ := json.Marshal(r)
	tmp := resultFile() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, resultFile())
}

// ErrNoService: ABA's service couldn't be asked, or didn't answer.
var ErrNoService = errors.New("ABA's service didn't answer")

// AskService asks ABA's service for the repair (ask sends it the request:
// svcctl's) and waits up to wait for its answer. An administrator's call:
// the answer is in the app's admin-only folder.
func AskService(ask func() error, wait time.Duration) (RepairResult, error) {
	t0 := time.Now().Add(-time.Second)
	if err := ask(); err != nil {
		return RepairResult{}, fmt.Errorf("%w: %v", ErrNoService, err)
	}
	for end := time.Now().Add(wait); time.Now().Before(end); time.Sleep(300 * time.Millisecond) {
		b, err := os.ReadFile(resultFile())
		if err != nil {
			continue
		}
		var r RepairResult
		if json.Unmarshal(b, &r) == nil && r.At.After(t0) {
			return r, nil
		}
	}
	return RepairResult{}, ErrNoService
}

// withRepairPrivileges runs f on a thread of its own with the backup,
// restore and take-ownership privileges switched on in that thread's token
// only (a copy of the process's), so nothing else in the process gets them.
func withRepairPrivileges(f func(tok windows.Token) error) error {
	runtime.LockOSThread()
	if err := windows.ImpersonateSelf(windows.SecurityImpersonation); err != nil {
		runtime.UnlockOSThread()
		return fmt.Errorf("ImpersonateSelf: %w", err)
	}
	defer func() {
		// A thread still wearing the privileges never goes back to the pool
		// (a locked thread whose goroutine ends is ended too).
		if windows.RevertToSelf() == nil {
			runtime.UnlockOSThread()
		}
	}()
	var tok windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, true, &tok); err != nil {
		return fmt.Errorf("OpenThreadToken: %w", err)
	}
	defer tok.Close()
	for _, name := range []string{"SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege"} {
		var luid windows.LUID
		n, _ := windows.UTF16PtrFromString(name)
		if err := windows.LookupPrivilegeValue(nil, n, &luid); err != nil {
			return err
		}
		tp := windows.Tokenprivileges{PrivilegeCount: 1}
		tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
		r, _, e := procAdjustTokenPrivileges.Call(uintptr(tok), 0, uintptr(unsafe.Pointer(&tp)), 0, 0, 0)
		if r == 0 {
			return fmt.Errorf("AdjustTokenPrivileges: %w", e)
		}
		if errors.Is(e, windows.ERROR_NOT_ALL_ASSIGNED) {
			return fmt.Errorf("%s isn't held: this needs ABA's service or an administrator", name)
		}
	}
	return f(tok)
}

var (
	advapi32                          = windows.NewLazySystemDLL("advapi32.dll")
	procAdjustTokenPrivileges         = advapi32.NewProc("AdjustTokenPrivileges")
	procCreatePrivateObjectSecurityEx = advapi32.NewProc("CreatePrivateObjectSecurityEx")
	procDestroyPrivateObjectSecurity  = advapi32.NewProc("DestroyPrivateObjectSecurity")
)

// winObj is one open file or folder of the repair.
type winObj struct {
	h        windows.Handle
	path     string
	dir      bool
	redirect bool
}

func (o *winObj) Path() string   { return o.path }
func (o *winObj) Dir() bool      { return o.dir }
func (o *winObj) Redirect() bool { return o.redirect }

// winRepairFS is repairFS on Windows: NtCreateFile relative to the open
// folder, with FILE_OPEN_REPARSE_POINT (a link is opened itself, and
// refused, never followed) and backup intent (the thread's privileges get
// it past whatever access list it has).
type winRepairFS struct {
	tok   windows.Token
	above []windows.Handle // Program Files and its Microsoft folder, held open
	ms    string           // that Microsoft folder's path
}

const (
	nameSurrogate = 0x20000000 // a reparse tag's "leads to another name" bit
	// What the repair needs on everything: read and change the owner and
	// access list (granted by the backup and restore privileges).
	repairAccess = windows.READ_CONTROL | windows.WRITE_DAC | windows.WRITE_OWNER | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE
	// Folders are also listed, and held so they can't be renamed or deleted
	// (and so swapped) while the walk is in them: no FILE_SHARE_DELETE.
	dirAccess = repairAccess | windows.FILE_LIST_DIRECTORY | windows.FILE_TRAVERSE
	dirShare  = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE
	allShare  = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
)

func (f *winRepairFS) closeAll() {
	for _, h := range f.above {
		windows.CloseHandle(h)
	}
	f.above = nil
}

// OpenRoot opens Program Files, its Microsoft folder and the root one name
// at a time (each checked not to be a link), keeping the two above open.
func (f *winRepairFS) OpenRoot(root string) (repairObj, error) {
	parts := strings.Split(root, `\`)
	if len(parts) < 4 || !strings.EqualFold(strings.Join(parts[len(parts)-2:], `\`), EdgeWebViewSubdir) {
		return nil, fmt.Errorf("%s isn't a WebView2 folder", root)
	}
	pf := strings.Join(parts[:len(parts)-2], `\`)
	u, err := windows.UTF16PtrFromString(pf)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(u, windows.FILE_LIST_DIRECTORY|windows.FILE_TRAVERSE|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		allShare, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", pf, err)
	}
	f.above = append(f.above, h)
	if dir, redirect, err := kindOf(h); err != nil || !dir || redirect {
		return nil, fmt.Errorf("%s: not a plain folder (%v)", pf, err)
	}
	// (These two were checked admin-only before (RepairRuntime): nobody
	// else can rename them, so they're held without blocking anyone.)
	ms, err := ntOpenAt(h, "Microsoft", windows.FILE_LIST_DIRECTORY|windows.FILE_TRAVERSE|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, allShare)
	if err != nil {
		return nil, fmt.Errorf(`%s\Microsoft: %w`, pf, err)
	}
	f.above = append(f.above, ms)
	f.ms = pf + `\Microsoft`
	if dir, redirect, err := kindOf(ms); err != nil || !dir || redirect {
		return nil, fmt.Errorf(`%s\Microsoft: not a plain folder (%v)`, pf, err)
	}
	return f.openIn(ms, root, parts[len(parts)-1])
}

func (f *winRepairFS) Open(dir repairObj, name string) (repairObj, error) {
	d := dir.(*winObj)
	return f.openIn(d.h, d.path+`\`+name, name)
}

// openIn opens name in the folder h (one name, relative to the handle):
// first for what any file needs, then, for a folder, again to list it and
// hold it. The second open is by name too, with the very NtCreateFile
// call (and backup intent) the first one made, and must find the same
// folder (its file ID) or nothing is done: ReOpenFile, used before, was
// refused with "Access is denied" on every folder on the round-3 PC
// night (it never reached the access lists: the root's own open had just
// worked with the same privileges).
func (f *winRepairFS) openIn(h windows.Handle, path, name string) (repairObj, error) {
	c, err := ntOpenAt(h, name, repairAccess, allShare)
	if err != nil {
		return nil, err
	}
	o := &winObj{h: c, path: path}
	o.dir, o.redirect, err = kindOf(c)
	if err != nil {
		windows.CloseHandle(c)
		return nil, err
	}
	if !o.dir && !o.redirect {
		var fi windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(c, &fi); err != nil {
			windows.CloseHandle(c)
			return nil, err
		}
		// a hard link to a file elsewhere, unless Edge's own (see edgeLinked)
		o.redirect = fi.NumberOfLinks > 1 && !f.edgeLinked(path, objID{fi.VolumeSerialNumber, fi.FileIndexHigh, fi.FileIndexLow})
	}
	if o.dir && !o.redirect {
		first, err := fileID(c)
		if err != nil {
			windows.CloseHandle(c)
			return nil, err
		}
		d, err := ntOpenAtOpts(h, name, dirAccess, dirShare, windows.FILE_DIRECTORY_FILE)
		windows.CloseHandle(c)
		if err != nil {
			if errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
				return nil, fmt.Errorf("couldn't hold the folder (a program has it open): %w", err)
			}
			return nil, fmt.Errorf("couldn't hold the folder: %w", err)
		}
		again, err := fileID(d)
		if err == nil && again != first {
			err = errors.New("it was swapped for another one meanwhile")
		}
		if err == nil {
			if dir, redirect, kerr := kindOf(d); kerr != nil || !dir || redirect {
				err = fmt.Errorf("it isn't a plain folder any more (%v)", kerr)
			}
		}
		if err != nil {
			windows.CloseHandle(d)
			return nil, fmt.Errorf("couldn't hold the folder: %w", err)
		}
		o.h = d
	}
	return o, nil
}

// objID is a file's or folder's identity: its volume and file index.
type objID struct{ vol, hi, lo uint32 }

func fileID(h windows.Handle) (objID, error) {
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return objID{}, err
	}
	return objID{fi.VolumeSerialNumber, fi.FileIndexHigh, fi.FileIndexLow}, nil
}

// edgeLinked: a file Edge's installer hard-linked between its own folders
// (Edge, EdgeCore and EdgeWebView share a version's files, such as its
// .manifest: on the round-4 PC night the repair stopped at the first one,
// so it never worked). Every name the file has must be in one of them,
// beside the WebView2 folder, and path must still name the file the walk
// has open (id). Anything else with a second name is refused as before:
// changing its permissions here would change them wherever else it is.
func (f *winRepairFS) edgeLinked(path string, id objID) bool {
	if f.ms == "" || idOf(path) != id {
		return false
	}
	names, err := fileNames(path)
	if err != nil || idOf(path) != id {
		return false
	}
	return namesInEdge(f.ms, filepath.VolumeName(path), names)
}

// idOf is the file ID of what path names now (zero if it can't be opened).
func idOf(path string) objID {
	u, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return objID{}
	}
	h, err := windows.CreateFile(u, windows.FILE_READ_ATTRIBUTES, allShare, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return objID{}
	}
	defer windows.CloseHandle(h)
	id, _ := fileID(h)
	return id
}

var (
	procFindFirstFileNameW = kernel32.NewProc("FindFirstFileNameW")
	procFindNextFileNameW  = kernel32.NewProc("FindNextFileNameW")
)

// fileNames lists every name a file has, as Windows gives them: from its
// volume's root, without the drive.
func fileNames(path string) ([]string, error) {
	u, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	h, _, e := procFindFirstFileNameW.Call(uintptr(unsafe.Pointer(u)), 0, uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&buf[0])))
	if windows.Handle(h) == windows.InvalidHandle {
		return nil, e
	}
	defer windows.FindClose(windows.Handle(h))
	var names []string
	for {
		names = append(names, windows.UTF16ToString(buf[:n]))
		if len(names) > 64 { // not Edge's: refused rather than half-checked
			return nil, errors.New("too many names")
		}
		n = uint32(len(buf))
		if r, _, _ := procFindNextFileNameW.Call(h, uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&buf[0]))); r == 0 {
			break
		}
	}
	return names, nil
}

func (f *winRepairFS) Close(obj repairObj) {
	if o, ok := obj.(*winObj); ok && o.h != 0 {
		windows.CloseHandle(o.h)
		o.h = 0
	}
}

// ntOpenAt opens name in dir with FILE_OPEN_REPARSE_POINT and backup intent.
func ntOpenAt(dir windows.Handle, name string, access, share uint32) (windows.Handle, error) {
	return ntOpenAtOpts(dir, name, access, share, 0)
}

// ntOpenAtOpts is ntOpenAt with more create options (FILE_DIRECTORY_FILE).
func ntOpenAtOpts(dir windows.Handle, name string, access, share, opts uint32) (windows.Handle, error) {
	u, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: dir, ObjectName: u, Attributes: windows.OBJ_CASE_INSENSITIVE}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var iosb windows.IO_STATUS_BLOCK
	var h windows.Handle
	st := windows.NtCreateFile(&h, access|windows.SYNCHRONIZE, &oa, &iosb, nil, 0, share, windows.FILE_OPEN,
		opts|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_OPEN_FOR_BACKUP_INTENT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if st != nil {
		if s, ok := st.(windows.NTStatus); ok {
			return 0, s.Errno()
		}
		return 0, st
	}
	return h, nil
}

// kindOf: whether h is a folder, and whether it's a link or junction
// (a reparse point that leads to another name; OneDrive's placeholders and
// the like are reparse points too, but lead nowhere else).
func kindOf(h windows.Handle) (dir, redirect bool, err error) {
	var t struct{ Attributes, ReparseTag uint32 }
	if err := windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo, (*byte)(unsafe.Pointer(&t)), uint32(unsafe.Sizeof(t))); err != nil {
		return false, false, err
	}
	redirect = t.Attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 && t.ReparseTag&nameSurrogate != 0
	return t.Attributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0, redirect, nil
}

// List reads the folder's names from its handle (FILE_FULL_DIR_INFO).
func (f *winRepairFS) List(dir repairObj) ([]string, error) {
	d := dir.(*winObj)
	buf := make([]byte, 64<<10)
	var names []string
	class := uint32(windows.FileFullDirectoryRestartInfo)
	for {
		err := windows.GetFileInformationByHandleEx(d.h, class, &buf[0], uint32(len(buf)))
		if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
			return names, nil
		}
		if err != nil {
			return nil, err
		}
		class = windows.FileFullDirectoryInfo
		// FILE_FULL_DIR_INFO: NextEntryOffset at 0, FileNameLength (bytes)
		// at 60, FileName at 68.
		for off := 0; off+68 <= len(buf); {
			next := int(binary.LittleEndian.Uint32(buf[off:]))
			n := int(binary.LittleEndian.Uint32(buf[off+60:]))
			if n%2 != 0 || off+68+n > len(buf) {
				return nil, errors.New("bad folder listing")
			}
			u := make([]uint16, n/2)
			for i := range u {
				u[i] = binary.LittleEndian.Uint16(buf[off+68+2*i:])
			}
			if name := windows.UTF16ToString(u); name != "." && name != ".." {
				names = append(names, name)
			}
			if next == 0 {
				break
			}
			off += next
		}
	}
}

// fileMapping is GENERIC_MAPPING for files and folders.
var fileMapping = [4]uint32{0x120089, 0x120116, 0x1200A0, 0x1F01FF}

const (
	sefDACLAutoInherit      = 0x01
	sefAvoidPrivilegeCheck  = 0x08
	sefAvoidOwnerCheck      = 0x10
	sefDefaultGroupFromPrnt = 0x40
)

// Fix gives obj what it would inherit from parent (the folder above the
// root for the root), as `icacls /reset` does, and an owner that is
// Administrators unless it already has a trusted one (SYSTEM,
// TrustedInstaller). The owner is decided first: an inherited CREATOR
// OWNER entry becomes an entry for it. What Windows would inherit is
// worked out by Windows (CreatePrivateObjectSecurityEx) and set on the
// handle alone (SetKernelObjectSecurity): nothing is passed down by path.
func (f *winRepairFS) Fix(obj, parent repairObj) (bool, error) {
	o := obj.(*winObj)
	ph := windows.Handle(0)
	if parent != nil {
		ph = parent.(*winObj).h
	} else if len(f.above) > 0 {
		ph = f.above[len(f.above)-1]
	}
	if ph == 0 {
		return false, errors.New("no parent folder")
	}
	psd, err := windows.GetSecurityInfo(ph, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, fmt.Errorf("read the parent's permissions: %w", err)
	}
	cur, err := windows.GetSecurityInfo(o.h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, fmt.Errorf("read its permissions: %w", err)
	}
	owner, _, _ := cur.Owner()
	if owner == nil || !TrustedSID(owner.String()) {
		owner, err = windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
		if err != nil {
			return false, err
		}
	}
	creator, err := windows.NewSecurityDescriptor()
	if err != nil {
		return false, err
	}
	if err := creator.SetOwner(owner, false); err != nil {
		return false, err
	}
	var newSD *windows.SECURITY_DESCRIPTOR
	isDir := uintptr(0)
	if o.dir {
		isDir = 1
	}
	r, _, e := procCreatePrivateObjectSecurityEx.Call(uintptr(unsafe.Pointer(psd)), uintptr(unsafe.Pointer(creator)), uintptr(unsafe.Pointer(&newSD)),
		0, isDir, sefDACLAutoInherit|sefAvoidPrivilegeCheck|sefAvoidOwnerCheck|sefDefaultGroupFromPrnt, uintptr(f.tok), uintptr(unsafe.Pointer(&fileMapping)))
	if r == 0 {
		return false, fmt.Errorf("CreatePrivateObjectSecurityEx: %w", e)
	}
	defer procDestroyPrivateObjectSecurity.Call(uintptr(unsafe.Pointer(&newSD)))
	if sameOwnerAndDACL(cur, newSD) {
		return false, nil
	}
	if err := windows.SetKernelObjectSecurity(o.h, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION, newSD); err != nil {
		return false, fmt.Errorf("set its owner and permissions: %w", err)
	}
	// What it has now must be admin-only.
	after, err := windows.GetSecurityInfo(o.h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return true, err
	}
	aOwner, _, _ := after.Owner()
	dacl, _, err := after.DACL()
	if err != nil || dacl == nil || aOwner == nil {
		return true, fmt.Errorf("no owner or access list after the repair (%v)", err)
	}
	aces, err := readACEs(dacl)
	if err != nil {
		return true, err
	}
	if w := UntrustedWriters(aOwner.String(), aces); len(w) > 0 {
		return true, fmt.Errorf("still changeable by %s", strings.Join(w, ", "))
	}
	return true, nil
}

// sameOwnerAndDACL: a and b have the same owner, the same DACL entries and
// the same "protected" (doesn't inherit) flag.
func sameOwnerAndDACL(a, b *windows.SECURITY_DESCRIPTOR) bool {
	ao, _, _ := a.Owner()
	bo, _, _ := b.Owner()
	if ao == nil || bo == nil || !ao.Equals(bo) {
		return false
	}
	ac, _, _ := a.Control()
	bc, _, _ := b.Control()
	if ac&windows.SE_DACL_PROTECTED != bc&windows.SE_DACL_PROTECTED {
		return false
	}
	ad, _, _ := a.DACL()
	bd, _, _ := b.DACL()
	if ad == nil || bd == nil {
		return ad == bd
	}
	return aclBytes(ad) == aclBytes(bd)
}

// aclBytes is an ACL's entries, byte for byte.
func aclBytes(acl *windows.ACL) string {
	var sb strings.Builder
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var a *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &a) != nil {
			return "?"
		}
		sb.Write(unsafe.Slice((*byte)(unsafe.Pointer(a)), a.Header.AceSize))
	}
	return sb.String()
}
