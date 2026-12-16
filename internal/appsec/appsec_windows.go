package appsec

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/sysenv"
)

// ScrubProcessEnv takes every WEBVIEW2_* variable out of this process's
// environment (and so out of the browser engine's, which inherits it), then
// sets the documented ones to their neutral values: WebView2 checks whether
// a variable exists, not whether it's empty, before falling back to registry
// overrides, so empty beats absent. (go-webview2 does the same on its own;
// this doesn't rely on it.) Call it first thing, before anything starts
// WebView2. It returns the names that had a value other than the neutral
// one: what someone planted. (go-webview2's package init already blanks
// the five documented variables before main runs, so in the app this
// reports only the others; all are gone either way.)
func ScrubProcessEnv() []string {
	var planted []string
	_, removed := ScrubWebView2Env(os.Environ())
	for _, name := range removed {
		if v := os.Getenv(name); v != neutralEnv[strings.ToUpper(name)] {
			planted = append(planted, name)
		}
		os.Unsetenv(name)
	}
	for name, v := range neutralEnv {
		os.Setenv(name, v)
	}
	return planted
}

var neutralEnv = map[string]string{
	"WEBVIEW2_BROWSER_EXECUTABLE_FOLDER":    "",
	"WEBVIEW2_USER_DATA_FOLDER":             "",
	"WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS": "",
	"WEBVIEW2_RELEASE_CHANNEL_PREFERENCE":   "0",
	"WEBVIEW2_PIPE_FOR_SCRIPT_DEBUGGER":     "",
}

// ResolveRuntime finds the machine-wide Evergreen WebView2 runtime from
// HKLM (which only administrators can change) and checks it on disk: under
// Program Files, every folder from Program Files down to it, its
// msedgewebview2.exe and the EmbeddedBrowserWebView.dll this process will
// load must be owned by SYSTEM, Administrators or TrustedInstaller, and
// writable by nobody else. It returns the runtime's folder, to pin WebView2
// to (never the per-user runtime, nor whatever the environment names).
// Its errors are *RuntimeError: what's wrong, for the person.
func ResolveRuntime() (string, error) {
	dir, roots, err := registeredRuntime()
	if err != nil {
		return "", err
	}
	if err := checkRuntime(dir, roots); err != nil {
		return "", err
	}
	return dir, nil
}

// registeredRuntime is the runtime's folder as EdgeUpdate recorded it in
// HKLM, checked from the path alone (ValidateRuntimeDir), and the Program
// Files folders.
func registeredRuntime() (string, []string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, EvergreenClientKey, registry.QUERY_VALUE|registry.WOW64_32KEY)
	if err != nil {
		kind := KindMissing
		if perUserRuntime() {
			kind = KindPerUser
		}
		return "", nil, &RuntimeError{Kind: kind, Err: fmt.Errorf("machine-wide WebView2 runtime not installed: %w", err)}
	}
	defer k.Close()
	location, _, err := k.GetStringValue("location")
	if err != nil {
		return "", nil, &RuntimeError{Kind: KindMissing, Err: fmt.Errorf("WebView2 runtime: no location: %w", err)}
	}
	pv, _, err := k.GetStringValue("pv")
	if err != nil || pv == "" || pv == "0.0.0.0" {
		return "", nil, &RuntimeError{Kind: KindMissing, Err: fmt.Errorf("WebView2 runtime: no version (%v)", err)}
	}
	dir := RuntimeDir(location, pv)
	roots := programFilesRoots()
	if err := ValidateRuntimeDir(dir, roots); err != nil {
		return "", nil, &RuntimeError{Kind: KindPlace, Path: dir, Err: err}
	}
	return dir, roots, nil
}

// perUserRuntime reports whether the person has a WebView2 runtime of
// their own (in their AppData; ABA never uses it).
func perUserRuntime() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, EvergreenClientKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	k.Close()
	return true
}

// runtimeRoot is the Program Files folder dir is under.
func runtimeRoot(dir string, roots []string) string {
	for _, r := range roots {
		r = strings.TrimRight(r, `\`)
		if len(dir) > len(r) && strings.EqualFold(dir[:len(r)+1], r+`\`) {
			return dir[:len(r)]
		}
	}
	return ""
}

// runtimeChecks are what must be admin-only for the runtime in dir: every
// folder from Program Files down to it, then its files that matter.
func runtimeChecks(dir string, roots []string) []string {
	root := runtimeRoot(dir, roots)
	check := []string{root}
	p := root
	for _, part := range strings.Split(dir[len(root)+1:], `\`) {
		p += `\` + part
		check = append(check, p)
	}
	return append(check, dir+`\msedgewebview2.exe`, dir+`\EBWebView\`+ebArch()+`\EmbeddedBrowserWebView.dll`)
}

// checkRuntime runs CheckAdminOnly over runtimeChecks.
func checkRuntime(dir string, roots []string) error {
	repairRoot, _ := RepairRoot(dir, roots)
	for _, c := range runtimeChecks(dir, roots) {
		if err := CheckAdminOnly(c); err != nil {
			kind := classifyCheck(c, repairRoot, err)
			re := &RuntimeError{Kind: kind, Path: c, Err: fmt.Errorf("%w: %w", ErrUntrustedRuntime, err)}
			switch {
			case kind == KindPermissions:
				re.Root = repairRoot
			case kind == KindPermissionsAbove && repairRoot != "" && strings.EqualFold(c, aboveRoot(repairRoot)):
				re.Root = c
			}
			return re
		}
	}
	return nil
}

func ebArch() string {
	switch runtime.GOARCH {
	case "arm64":
		return "arm64"
	case "386":
		return "x86"
	}
	return "x64"
}

// programFilesRoots are the Program Files folders, from HKLM (machine
// settings only administrators can change), not from environment variables.
// Not from SHGetKnownFolderPath either: called on the app's main thread,
// which Wails locks and starts GDI+ on before main runs, it never returns.
func programFilesRoots() []string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return nil
	}
	defer k.Close()
	var out []string
	for _, name := range []string{"ProgramFilesDir (x86)", "ProgramFilesDir"} {
		if p, _, err := k.GetStringValue(name); err == nil && p != "" {
			out = append(out, p)
		}
	}
	return out
}

// CheckAdminOnly fails unless path exists, isn't a link or junction, and
// only SYSTEM, Administrators and TrustedInstaller own it or may change it.
func CheckAdminOnly(path string) error {
	u, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attrs, err := windows.GetFileAttributes(u)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("%s: %w", path, ErrLink)
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("%s: no owner", path)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if dacl == nil {
		return fmt.Errorf("%s: no access list (open to everyone)", path)
	}
	aces, err := readACEs(dacl)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if w := UntrustedWriters(owner.String(), aces); len(w) > 0 {
		return &writableError{msg: fmt.Sprintf("%s: may be changed by %s", path, strings.Join(w, ", ")), path: path}
	}
	return nil
}

func readACEs(acl *windows.ACL) ([]ACE, error) {
	var out []ACE
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var a *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &a); err != nil {
			return nil, err
		}
		e := ACE{Mask: uint32(a.Mask), InheritOnly: a.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0}
		allow, ok := ACEKind(a.Header.AceType)
		if !ok {
			// Object entries: none are expected on files and folders, and
			// their SID isn't where this reads it. Treat as a refusal.
			return nil, fmt.Errorf("unexpected access entry type %d", a.Header.AceType)
		}
		// Plain and conditional (callback) entries both start with the
		// mask and the SID; a callback entry's condition comes after.
		e.Allow = allow
		e.SID = (*windows.SID)(unsafe.Pointer(&a.SidStart)).String()
		out = append(out, e)
	}
	return out, nil
}

// adminOnlySDDL: owned by Administrators; SYSTEM and Administrators,
// nobody else, not inherited from ProgramData (where everyone may create
// folders).
const adminOnlySDDL = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// PrepareAppDir creates the app's folder in ABA's data folder
// (paths.AppDir) admin-only from the start if it's missing, and refuses one
// someone else could have made or could change (a person can create
// folders in ProgramData).
func PrepareAppDir() (string, error) {
	for _, d := range []string{paths.DataDir(), paths.AppDir()} {
		if err := mkdirAdminOnly(d); err != nil {
			return "", err
		}
		if err := CheckAdminOnly(d); err != nil {
			return "", err
		}
	}
	return paths.AppDir(), nil
}

func mkdirAdminOnly(dir string) error {
	sd, err := windows.SecurityDescriptorFromString(adminOnlySDDL)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	u, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	if err := windows.CreateDirectory(u, sa); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return fmt.Errorf("%s: %w", dir, err)
	}
	return nil
}

// WebViewDir is the locked (not elevated) view's WebView2 profile folder,
// in the person's own LocalAppData. It is the person's, and their
// programs', to change: an elevated app never uses it (ErrElevatedProfile;
// the full view has FullViewDir). The two never share one: Microsoft says
// not to share a profile between an elevated and a not elevated app.
//
// Where LocalAppData is comes from the machine's list of profiles (by the
// account's SID), not from %LOCALAPPDATA%: the person's variables go along
// into the elevated app, and an administrator creating folders where they
// say is more than the person may do (see package sysenv). The folder is
// made the way bait folders are (baits.MakeDirFor): part by part from the
// profile, through handles, so a junction the person put anywhere on the
// way (AppData\Local itself included) can't make it land elsewhere.
func WebViewDir() (string, error) {
	if IsElevated() {
		return "", ErrElevatedProfile
	}
	u, err := currentUser()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(u.LocalAppData, "ABA", "webview")
	if err := baits.MakeDirFor(u, dir); err != nil {
		return "", err
	}
	return dir, nil
}

// ErrElevatedProfile: an elevated app asked for the locked view's profile
// in the person's AppData.
var ErrElevatedProfile = errors.New("the elevated app doesn't use the browser data in the person's own folder")

// FullViewDir is the elevated (full) view's WebView2 profile folder:
// paths.AppWebViewRoot()\<SID>-<session>-<128 random bits>, new at every
// start, its name handed only to the app's own browser.
//
// WebView2 runs its browser processes with the person's ordinary rights
// even when the app is elevated (docs/app-phase0.md), so they, and with
// them any program running as the person, must be able to write in it.
// What makes it safe to hand to an elevated app is that nothing in it
// outlasts the app and nothing can be put there before it starts: the
// folder is created new with FullViewSDDL under a name nobody can know in
// advance, then checked (FullViewWriters) through a handle that doesn't
// follow a junction; earlier starts' folders are deleted. The root is
// owned by Administrators and administrators-only (setup makes it,
// PrepareFullViewRoot; one someone else made is moved aside). The old
// shared profile in the person's AppData is never read, and nothing from
// it is carried over.
func FullViewDir() (string, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	var sess uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &sess); err != nil {
		return "", err
	}
	return prepareFullView(paths.AppWebViewRoot(), tu.User.Sid.String(), sess)
}

// prepareFullView is FullViewDir with its root, person and session given.
func prepareFullView(root, sid string, sess uint32) (string, error) {
	if !sidRe.MatchString(sid) {
		return "", fmt.Errorf("not an account SID: %q", sid)
	}
	root, err := prepareFullViewRoot(root)
	if err != nil {
		return "", err
	}
	sd, err := windows.SecurityDescriptorFromString(FullViewSDDL(sid))
	if err != nil {
		return "", err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	// Each start gets a new folder with a name nobody can guess (128
	// random bits), made here or not at all: nothing from before is ever
	// used, and nothing has to be moved out of the way first.
	for try := 0; ; try++ {
		name, err := fullViewName(sid, sess)
		if err != nil {
			return "", err
		}
		dir := filepath.Join(root, name)
		u, err := windows.UTF16PtrFromString(dir)
		if err != nil {
			return "", err
		}
		err = windows.CreateDirectory(u, sa)
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) && try < 3 {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("%s: %w", dir, err)
		}
		if err := checkFullView(dir, sid); err != nil {
			return "", err
		}
		// Earlier starts' folders go (through handles, never following a
		// link); one still held goes next time.
		go removeStale(root, sid, sess, name)
		return dir, nil
	}
}

// fullViewName is a new folder name for sid's session sess.
func fullViewName(sid string, sess uint32) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s-%d-%s", sid, sess, hex.EncodeToString(b[:])), nil
}

// staleName says whether name in the root is an earlier folder of sid's
// session sess (or one moved aside by an older version), not current.
func staleName(name, current, sid string, sess uint32) bool {
	if strings.EqualFold(name, current) {
		return false
	}
	if strings.HasPrefix(name, asidePrefix) {
		return true
	}
	base := fmt.Sprintf("%s-%d", sid, sess)
	if strings.EqualFold(name, base) { // the fixed name of an older version
		return true
	}
	rest, ok := strings.CutPrefix(strings.ToLower(name), strings.ToLower(base)+"-")
	return ok && randomPart.MatchString(rest)
}

var randomPart = regexp.MustCompile(`^[0-9a-f]{32}$`)

// The checks prepareFullView makes (tests under Wine, which keeps no
// owners or access lists, put in ones that only look for links).
var (
	checkFullView     = CheckFullViewDir
	checkFullViewRoot = CheckAdminOnly
)

// sidRe: an account SID as Windows writes it.
var sidRe = regexp.MustCompile(`^S-1-[0-9]+(-[0-9]+){1,14}$`)

// PrepareFullViewRoot makes the full view's root (paths.AppWebViewRoot)
// administrators-only, owned by Administrators. Setup runs it, so it is
// there before anyone could make it; the app checks it again each start.
func PrepareFullViewRoot() error {
	_, err := prepareFullViewRoot(paths.AppWebViewRoot())
	return err
}

// prepareFullViewRoot makes root administrators-only if it's missing. One
// anyone else could have made or could change (a person may create
// folders in ProgramData) is moved aside, once, and made again; if even
// that can't be done, a new root next to it with a name nobody can guess
// is used instead (fullViewRoots finds it), so the window still opens.
// It returns the root to use.
func prepareFullViewRoot(root string) (string, error) {
	if err := mkdirAdminOnly(root); err == nil {
		if err := checkFullViewRoot(root); err == nil {
			return root, nil
		}
	}
	if aside, err := randomSuffix(root + ".untrusted-"); err == nil {
		if windows.MoveFileEx(windows.StringToUTF16Ptr(root), windows.StringToUTF16Ptr(aside), 0) == nil {
			if err := mkdirAdminOnly(root); err == nil && checkFullViewRoot(root) == nil {
				return root, nil
			}
		}
	}
	alt, err := randomSuffix(root + "-")
	if err != nil {
		return "", err
	}
	u, err := windows.UTF16PtrFromString(alt)
	if err != nil {
		return "", err
	}
	sd, err := windows.SecurityDescriptorFromString(adminOnlySDDL)
	if err != nil {
		return "", err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	if err := windows.CreateDirectory(u, sa); err != nil { // new, made here
		return "", fmt.Errorf("%s: %w", alt, err)
	}
	if err := checkFullViewRoot(alt); err != nil {
		return "", err
	}
	return alt, nil
}

// randomSuffix is prefix followed by 128 random bits in hex.
func randomSuffix(prefix string) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b[:]), nil
}

// fullViewRoots are the root and any stand-in roots prepareFullViewRoot
// made next to it.
func fullViewRoots() []string {
	root := paths.AppWebViewRoot()
	out := []string{root}
	names, _ := readDirNames(filepath.Dir(root))
	pre := strings.ToLower(filepath.Base(root)) + "-"
	for _, n := range names {
		if rest, ok := strings.CutPrefix(strings.ToLower(n), pre); ok && randomPart.MatchString(rest) {
			out = append(out, filepath.Join(filepath.Dir(root), n))
		}
	}
	return out
}

// asidePrefix starts the names of folders an older version moved aside in
// the root, to be deleted.
const asidePrefix = "old-"

// removeStale deletes sid's session sess's earlier folders in root (all
// but current), through handles (baits.RemoveChildTree): what's still busy
// goes next time.
func removeStale(root, sid string, sess uint32, current string) {
	names, err := readDirNames(root)
	if err != nil {
		return
	}
	for _, n := range names {
		if staleName(n, current, sid, sess) {
			baits.RemoveChildTree(root, n)
		}
	}
}

// CheckFullViewDir fails unless dir is a folder (not a junction or link)
// whose owner and access list are what FullViewWriters allows for the
// person whose SID is sid. It reads them through one handle that doesn't
// follow a reparse point.
func CheckFullViewDir(dir, sid string) error {
	u, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(u, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	defer windows.CloseHandle(h)
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("%s: %w", dir, ErrLink)
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fmt.Errorf("%s isn't a folder", dir)
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	return fullViewSDProblem(dir, sd, sid)
}

func fullViewSDProblem(dir string, sd *windows.SECURITY_DESCRIPTOR, sid string) error {
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("%s: no owner", dir)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	if dacl == nil {
		return fmt.Errorf("%s: no access list (open to everyone)", dir)
	}
	aces, err := readACEs(dacl)
	if err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	if w := FullViewWriters(owner.String(), aces, sid); len(w) > 0 {
		return fmt.Errorf("%s: may be changed by %s", dir, strings.Join(w, ", "))
	}
	return nil
}

// RemoveFullViewDirs deletes the full view's browser data of everyone
// (paths.AppWebViewRoot, any stand-in root, and what's in them, through
// handles); what's still held by an open app's browser stays (that app
// deletes its own as it closes, RemoveFullViewDir). It reports how many it
// removed.
func RemoveFullViewDirs() (int, error) {
	n := 0
	var errs []error
	for _, root := range fullViewRoots() {
		if err := CheckAdminOnly(root); err != nil {
			if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
				continue
			}
			errs = append(errs, err)
			continue
		}
		names, err := readDirNames(root)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		clean := true
		for _, name := range names {
			removed, err := baits.RemoveChildTree(root, name)
			if removed && err == nil {
				n++
			}
			if err != nil {
				errs = append(errs, err)
				clean = false
			}
		}
		if clean {
			windows.RemoveDirectory(windows.StringToUTF16Ptr(root))
		}
	}
	return n, errors.Join(errs...)
}

// RemoveFullViewDir deletes this app's own full-view browser data (dir,
// from FullViewDir) as it closes after an uninstall, and its root once it
// is empty.
func RemoveFullViewDir(dir string) error {
	root := ""
	for _, r := range fullViewRoots() {
		if dir != "" && strings.EqualFold(filepath.Dir(dir), r) {
			root = r
		}
	}
	if root == "" {
		return fmt.Errorf("%s isn't in %s", dir, paths.AppWebViewRoot())
	}
	var err error
	for try := 0; try < 20; try++ { // the browser processes take a moment to end
		if _, err = baits.RemoveChildTree(root, filepath.Base(dir)); err == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	windows.RemoveDirectory(windows.StringToUTF16Ptr(root)) // only if nothing else is in it
	return err
}

// RemoveWebViewDir deletes the locked view's WebView2 profile (WebViewDir) and ABA's
// folder there once it's empty: after uninstall the app does this itself as
// it closes, since the uninstall can't while the app's browser processes
// hold it. Through handles, never following a junction or link.
func RemoveWebViewDir() error {
	u, err := currentUser()
	if err != nil {
		return err
	}
	aba := filepath.Join(u.LocalAppData, "ABA")
	var rerr error
	for try := 0; try < 20; try++ { // the browser processes take a moment to end
		if _, rerr = baits.RemoveTreeFor(u, filepath.Join(aba, "webview")); rerr == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	baits.RemoveDirFor(u, aba) // only if nothing else is in it
	return rerr
}

func currentUser() (config.UserInfo, error) {
	base := sysenv.LocalAppData()
	if base == "" {
		return config.UserInfo{}, errors.New("this account's profile folder isn't in Windows' list of profiles")
	}
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return config.UserInfo{}, err
	}
	return config.UserInfo{SID: tu.User.Sid.String(), Profile: sysenv.CurrentProfile(), LocalAppData: base}, nil
}

// IsElevated reports whether this process has an elevated (full)
// administrator token.
func IsElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// RelaunchElevated starts this program again with args, asking Windows for
// administrator rights (the UAC prompt on the secure desktop).
func RelaunchElevated(args ...string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	var q []string
	for _, a := range args {
		q = append(q, syscall.EscapeArg(a))
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	params, _ := windows.UTF16PtrFromString(strings.Join(q, " "))
	dir, _ := windows.UTF16PtrFromString(filepath.Dir(exe))
	return windows.ShellExecute(0, verb, file, params, dir, windows.SW_SHOWNORMAL)
}

var (
	kernel32                       = windows.NewLazySystemDLL("kernel32.dll")
	procCreateBoundaryDescriptorW  = kernel32.NewProc("CreateBoundaryDescriptorW")
	procAddSIDToBoundaryDescriptor = kernel32.NewProc("AddSIDToBoundaryDescriptor")
	procDeleteBoundaryDescriptor   = kernel32.NewProc("DeleteBoundaryDescriptor")
	procCreatePrivateNamespaceW    = kernel32.NewProc("CreatePrivateNamespaceW")
	procOpenPrivateNamespaceW      = kernel32.NewProc("OpenPrivateNamespaceW")
	procClosePrivateNamespace      = kernel32.NewProc("ClosePrivateNamespace")
)

// ErrAlreadyRunning: another elevated copy of the app has this session.
var ErrAlreadyRunning = errors.New("ABA is already open")

// Instance holds the single-instance lock until Release.
type Instance struct {
	ns, mutex windows.Handle
}

// Release lets another copy start.
func (i *Instance) Release() {
	windows.CloseHandle(i.mutex)
	procClosePrivateNamespace.Call(uintptr(i.ns), 0)
}

// SingleInstance takes the app's lock for this session: a mutex in a
// private object namespace whose boundary is the Administrators group.
// Only an elevated administrator can create or open that namespace, so a
// program running as the person can neither take the name first (to keep
// ABA from opening) nor pretend to be the open copy. Returns
// ErrAlreadyRunning when another copy holds it.
func SingleInstance() (*Instance, error) {
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, err
	}
	bname, _ := windows.UTF16PtrFromString("ABA-app-boundary")
	bd, _, e := procCreateBoundaryDescriptorW.Call(uintptr(unsafe.Pointer(bname)), 0)
	if bd == 0 {
		return nil, fmt.Errorf("CreateBoundaryDescriptor: %w", e)
	}
	// AddSIDToBoundaryDescriptor may move the descriptor (it takes &bd):
	// delete whatever bd is at the end, not the first one.
	defer func() { procDeleteBoundaryDescriptor.Call(bd) }()
	if r, _, e := procAddSIDToBoundaryDescriptor.Call(uintptr(unsafe.Pointer(&bd)), uintptr(unsafe.Pointer(admins))); r == 0 {
		return nil, fmt.Errorf("AddSIDToBoundaryDescriptor: %w", e)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;SY)(A;;GA;;;BA)")
	if err != nil {
		return nil, err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	alias, _ := windows.UTF16PtrFromString("ABAApp")
	ns, _, e := procCreatePrivateNamespaceW.Call(uintptr(unsafe.Pointer(&sa)), bd, uintptr(unsafe.Pointer(alias)))
	if ns == 0 {
		if !errors.Is(e, windows.ERROR_ALREADY_EXISTS) {
			return nil, fmt.Errorf("CreatePrivateNamespace: %w", e)
		}
		ns, _, e = procOpenPrivateNamespaceW.Call(bd, uintptr(unsafe.Pointer(alias)))
		if ns == 0 {
			return nil, fmt.Errorf("OpenPrivateNamespace: %w", e)
		}
	}
	var sess uint32
	windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &sess)
	name, _ := windows.UTF16PtrFromString(fmt.Sprintf(`ABAApp\app-session-%d`, sess))
	h, err := windows.CreateMutex(&sa, false, name)
	if h == 0 {
		procClosePrivateNamespace.Call(ns, 0)
		return nil, fmt.Errorf("CreateMutex: %w", err)
	}
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		windows.CloseHandle(h)
		procClosePrivateNamespace.Call(ns, 0)
		return nil, ErrAlreadyRunning
	}
	return &Instance{ns: windows.Handle(ns), mutex: h}, nil
}
