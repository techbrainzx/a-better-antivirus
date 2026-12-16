package config

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/logx"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/winsec"
)

// The data folder is C:\ProgramData\FileAccessMonitor, and anyone may make a
// folder in C:\ProgramData. So a program running as a standard user could
// make that folder before ABA is installed (or after it's uninstalled,
// before it's installed again): a folder of its own (whose owner can always
// change who may read and write it: ABA's settings, secrets and records
// included), or a junction to a folder elsewhere (ABA, as SYSTEM, would then
// write its files there and lock that folder's permissions down).
//
// claimDir looks at who owns the folder that's there:
//   - an administrator (SYSTEM, the Administrators group, or an account in
//     it, as Windows works that out for a sign-in of theirs): it's kept as it
//     is, and made the Administrators group's;
//   - anyone else, or a junction or link, or a file: it's moved aside
//     (renamed: nothing in it is read or deleted), a new one made, and the
//     service's log and `aba doctor` say so. That includes an account ABA
//     can't check (deleted since, a domain account whose domain can't be
//     reached right now, a work or school account): what's in a folder
//     isn't safe to use unless an administrator made it. Its maker could
//     have put settings in it (programs to trust, alerts sent to them),
//     links inside it to where ABA's writes would land, or still hold it
//     open to add those later, whatever is done to the folder's owner and
//     permissions now. (Older versions never set the folder's owner, so
//     it's whoever made it: usually the Administrators group, or with User
//     Account Control off an administrator's own account, which is
//     checked. Settings of an older install whose maker can't be checked
//     start again from the defaults; the old folder stays where it was
//     moved, for an administrator to look at.)

// claimDataDir: claimDir, for the data folder, before anything is made
// in it (see LockDataDir).
func claimDataDir(dir string) error { return claimDir(dir) }

// ClaimDataDir makes the data folder now if it's missing: private, owned
// by the Administrators group (a first install does this at once, before
// it asks anything: install.FreshDataDir). One that's there is looked at
// as claimDir does.
func ClaimDataDir() error { return claimDir(paths.DataDir()) }

// asideName is where dir is moved aside to: its name, movedAsideMark, the
// time and 64 random bits (nobody can make that folder ahead of time).
func asideName(dir string) string {
	var b [8]byte
	rand.Read(b[:])
	return dir + movedAsideMark + time.Now().Format("20060102-150405") + "-" + hex.EncodeToString(b[:])
}

// claimDir makes sure dir is a plain folder an administrator (or SYSTEM)
// made, or moves it aside (see above), making it if it isn't there: private
// from the start (made the plain way, it would have C:\ProgramData's
// permissions for a moment, which let anyone add files to it).
func claimDir(dir string) error {
	var why, movedTo string
	for try := 0; try < 3; try++ {
		h, err := openItself(dir, windows.WRITE_OWNER|windows.WRITE_DAC)
		if errors.Is(err, os.ErrNotExist) {
			err = makePrivateDir(dir)
			if errors.Is(err, os.ErrExist) {
				continue // something made it meanwhile: looked at again
			}
			if err == nil && movedTo != "" {
				dataDirNote(dir, fmt.Sprintf("The data folder %s %s: it was moved aside to %s (nothing in it was read or deleted), and ABA started again in a new one, with its default settings. If it was yours, an administrator can look at what's in it; delete it once you have.", dir, why, movedTo))
			}
			return err
		}
		if err != nil {
			return fmt.Errorf("%s: %w", dir, err)
		}
		var v verdict
		v, why = judge(h)
		if v == admins {
			err = takeOver(h)
			if err == nil {
				// What was taken over must still be a plain folder.
				if again, _ := judge(h); again != admins {
					windows.CloseHandle(h)
					continue
				}
			}
			windows.CloseHandle(h)
			if err != nil {
				return fmt.Errorf("%s: making it the Administrators group's: %w", dir, err)
			}
			return nil
		}
		windows.CloseHandle(h)
		// Opened again to be moved (only now: ABA's own folder may be open in
		// a program that doesn't let it be), and looked at again on that
		// handle: what's moved is what was found wanting.
		if h, err = openItself(dir, windows.DELETE); err == nil {
			if v, why = judge(h); v != admins {
				to := asideName(dir)
				if err = renameHandle(h, to); err == nil {
					movedTo = to
				}
			}
			windows.CloseHandle(h)
		}
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("%s %s, and couldn't be moved aside (%w): ABA won't use it; an administrator can delete it", dir, why, err)
		}
	}
	return fmt.Errorf("%s %s, and keeps being made again: ABA won't use it", dir, why)
}

// dataDirNote puts line in the service's log in dir (the data folder).
func dataDirNote(dir, line string) {
	logx.New(filepath.Join(dir, filepath.Base(paths.LogFile())), false).Printf("%s", line)
}

// openItself opens p as itself (a junction or link there is opened, not
// followed) to look at it, and for access (WRITE_OWNER, WRITE_DAC, DELETE:
// granted whatever its owner allows, by the restore privilege).
func openItself(p string, access uint32) (windows.Handle, error) {
	winsec.EnablePrivilege("SeBackupPrivilege")
	winsec.EnablePrivilege("SeRestorePrivilege")
	u, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(u, access|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
}

// makePrivateDir makes folder dir with the data folder's private
// permissions from the start (os.ErrExist if something is there), the
// Administrators group's.
func makePrivateDir(dir string) error {
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(privateSDDL)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	u, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	if err := windows.CreateDirectory(u, sa); err != nil {
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return os.ErrExist
		}
		return fmt.Errorf("%s: %w", dir, err)
	}
	// (Whoever made it owns it: made the group's, as a folder kept is.)
	h, err := openItself(dir, windows.WRITE_OWNER|windows.WRITE_DAC)
	if err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	defer windows.CloseHandle(h)
	return takeOver(h)
}

// verdict is what claimDir makes of the folder that's there.
type verdict int

const (
	admins verdict = iota // an administrator's: kept
	theirs                // positively not: moved aside
	unsure                // whose can't be told: moved aside too (see above)
)

// judge says whose the folder open as h is, and why when it isn't plainly
// an administrator's.
func judge(h windows.Handle) (verdict, string) {
	var t struct{ Attributes, ReparseTag uint32 }
	if err := windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo, (*byte)(unsafe.Pointer(&t)), uint32(unsafe.Sizeof(t))); err != nil {
		// (Not even what it is: it isn't kept as a folder.)
		return theirs, "couldn't be looked at (" + err.Error() + ")"
	}
	switch {
	case t.Attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
		return theirs, "is a junction or link (ABA never makes one)"
	case t.Attributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0:
		return theirs, "isn't a folder"
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return unsure, "has an owner that couldn't be read (" + err.Error() + ")"
	}
	o, _, err := sd.Owner()
	if err != nil || o == nil {
		return unsure, "has no owner"
	}
	return judgeOwner(o)
}

// trustedInstaller is NT SERVICE\TrustedInstaller (Windows' own installer).
const trustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// judgeOwner says whether o, a folder's owner, is an administrator: SYSTEM,
// the Administrators group, Windows' installer, whoever runs this (the
// elevated installer or the service), or an account in the Administrators
// group (with User Account Control off, or "Object creator" as the default
// owner, what an administrator makes is theirs, not the group's).
func judgeOwner(o *windows.SID) (verdict, string) {
	for _, w := range []windows.WELL_KNOWN_SID_TYPE{windows.WinLocalSystemSid, windows.WinBuiltinAdministratorsSid} {
		if o.IsWellKnown(w) {
			return admins, ""
		}
	}
	if s, err := windows.StringToSid(trustedInstaller); err == nil && o.Equals(s) {
		return admins, ""
	}
	if tu, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil && o.Equals(tu.User.Sid) && !firstInstall.Load() {
		return admins, ""
	}
	who := o.String()
	name, domain, use, err := o.LookupAccount("")
	if err == nil {
		who = domain + `\` + name
	}
	// On a first install only a folder SYSTEM, the Administrators group or
	// Windows' installer owns is kept: an account's own folder may be
	// anyone's doing (SetFirstInstall).
	if firstInstall.Load() {
		return theirs, "was made by " + who + ", and on a first install ABA only keeps a folder SYSTEM or the Administrators group made"
	}
	// Windows' own service accounts: never administrators.
	for _, w := range []windows.WELL_KNOWN_SID_TYPE{windows.WinLocalServiceSid, windows.WinNetworkServiceSid} {
		if o.IsWellKnown(w) {
			return theirs, "was made by " + who + ", who isn't an administrator"
		}
	}
	switch {
	case err != nil:
		return unsure, "was made by " + who + ", an account that couldn't be looked up (" + err.Error() + "; deleted since, or its domain can't be reached)"
	case use != windows.SidTypeUser:
		// A group or the like (not something a standard user can give a
		// folder of theirs: only their own account).
		return unsure, "is owned by " + who + ", which isn't a person's account"
	}
	in, err := inAdministrators(o)
	switch {
	case err != nil:
		return unsure, "was made by " + who + ", whose groups couldn't be worked out (" + err.Error() + ")"
	case in:
		return admins, ""
	case strings.HasPrefix(o.String(), "S-1-12-1-"):
		// A work or school (Microsoft Entra ID) account: it can be an
		// administrator by a role of its organisation's, which isn't known
		// on this PC until it signs in.
		return unsure, "was made by " + who + ", a work or school account that may be an administrator by its organisation's say"
	}
	return theirs, "was made by " + who + ", who isn't an administrator"
}

var (
	modAuthz                           = windows.NewLazySystemDLL("authz.dll")
	procAuthzInitializeResourceManager = modAuthz.NewProc("AuthzInitializeResourceManager")
	procAuthzInitializeContextFromSid  = modAuthz.NewProc("AuthzInitializeContextFromSid")
	procAuthzGetInformationFromContext = modAuthz.NewProc("AuthzGetInformationFromContext")
	procAuthzFreeContext               = modAuthz.NewProc("AuthzFreeContext")
	procAuthzFreeResourceManager       = modAuthz.NewProc("AuthzFreeResourceManager")
)

// inAdministrators says whether account sid is in the Administrators
// group, directly or through other groups, as Windows works it out for a
// sign-in of theirs (for a domain account, by asking the domain).
func inAdministrators(sid *windows.SID) (bool, error) {
	if err := procAuthzInitializeContextFromSid.Find(); err != nil {
		return false, err
	}
	call := func(p *windows.LazyProc, args ...uintptr) error {
		if r, _, e := p.Call(args...); r == 0 {
			if e == nil || e == windows.Errno(0) {
				return fmt.Errorf("%s failed", p.Name)
			}
			return e
		}
		return nil
	}
	const authzRMFlagNoAudit = 1
	var rm uintptr
	if err := call(procAuthzInitializeResourceManager, authzRMFlagNoAudit, 0, 0, 0, 0, uintptr(unsafe.Pointer(&rm))); err != nil {
		return false, err
	}
	defer procAuthzFreeResourceManager.Call(rm)
	// AuthzInitializeContextFromSid(Flags, UserSid, hResourceManager,
	// pExpirationTime, Identifier (a LUID, by value), DynamicGroupArgs,
	// phAuthzClientContext).
	args := []uintptr{0, uintptr(unsafe.Pointer(sid)), rm, 0, 0}
	if unsafe.Sizeof(uintptr(0)) == 4 {
		args = append(args, 0) // (the LUID's high half, on 32-bit Windows)
	}
	var ctx uintptr
	args = append(args, 0, uintptr(unsafe.Pointer(&ctx)))
	if err := call(procAuthzInitializeContextFromSid, args...); err != nil {
		return false, err
	}
	defer procAuthzFreeContext.Call(ctx)
	const authzContextInfoGroupsSids = 2
	var n uint32
	procAuthzGetInformationFromContext.Call(ctx, authzContextInfoGroupsSids, 0, uintptr(unsafe.Pointer(&n)), 0)
	if n == 0 {
		return false, errors.New("no groups")
	}
	buf := make([]uint64, (n+7)/8) // (TOKEN_GROUPS: pointers, aligned)
	if err := call(procAuthzGetInformationFromContext, ctx, authzContextInfoGroupsSids, uintptr(n), uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&buf[0]))); err != nil {
		return false, err
	}
	for _, g := range (*windows.Tokengroups)(unsafe.Pointer(&buf[0])).AllGroups() {
		if g.Sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
			return true, nil
		}
	}
	return false, nil
}

// takeOver makes the folder open as h (with WRITE_OWNER) the
// Administrators group's, unless it's SYSTEM's or the group's already, so
// whoever made it keeps no say over who may get in, which an owner always
// has (lockDir then makes it private, by name).
func takeOver(h windows.Handle) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	if o, _, _ := sd.Owner(); o != nil && (o.IsWellKnown(windows.WinLocalSystemSid) || o.IsWellKnown(windows.WinBuiltinAdministratorsSid)) {
		return nil
	}
	ba, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, ba, nil, nil, nil)
}

// renameHandle moves the file or folder open as h (with DELETE) to to, a
// full path. (A bare name would be taken as one in this process's current
// folder, not in the folder it's in.)
func renameHandle(h windows.Handle, to string) error {
	if !filepath.IsAbs(to) {
		return fmt.Errorf("%s isn't a full path", to)
	}
	n, err := windows.UTF16FromString(`\??\` + to)
	if err != nil {
		return err
	}
	n = n[:len(n)-1]
	// FILE_RENAME_INFO: ReplaceIfExists (a BOOLEAN, padded), RootDirectory,
	// FileNameLength (bytes), FileName.
	type renameInfo struct {
		Replace uint32
		Root    windows.Handle
		Length  uint32
	}
	head := int(unsafe.Offsetof(renameInfo{}.Length)) + 4
	buf := make([]byte, head+len(n)*2+2)
	ri := (*renameInfo)(unsafe.Pointer(&buf[0]))
	ri.Length = uint32(len(n) * 2)
	copy(unsafe.Slice((*uint16)(unsafe.Pointer(&buf[head])), len(n)), n)
	return windows.SetFileInformationByHandle(h, windows.FileRenameInfo, &buf[0], uint32(len(buf)))
}

// MoveDataDirAside renames the data folder (as itself: a junction or link
// is moved, not followed; nothing in it is read or deleted) to
// <data folder><movedAsideMark><when>, for a first install that can't show
// the folder is an earlier ABA's (install.FreshDataDir). It returns where
// it went ("": there was none).
func MoveDataDirAside() (string, error) { return moveAside(paths.DataDir()) }

func moveAside(dir string) (string, error) {
	h, err := openItself(dir, windows.DELETE)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("%s: %w", dir, err)
	}
	defer windows.CloseHandle(h)
	to := asideName(dir)
	if err := renameHandle(h, to); err != nil {
		return "", fmt.Errorf("%s couldn't be moved aside: %w", dir, err)
	}
	return to, nil
}
