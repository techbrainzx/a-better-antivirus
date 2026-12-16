package appsec

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// RepairDataDir puts ABA's data folder (paths.DataDir) back to
// administrators only (see datafix.go): it removes what others were given,
// never adds anything, and never follows a link. Then it checks the folder
// the way the app does (PrepareAppDir). It needs SYSTEM or an elevated
// administrator (the backup, restore and take-ownership privileges, on its
// own thread only).
func RepairDataDir() (DataRepairReport, error) {
	root := paths.DataDir()
	var rep DataRepairReport
	err := withRepairPrivileges(func(tok windows.Token) error {
		fsys := &winDataFS{winRepairFS: winRepairFS{tok: tok}}
		defer fsys.closeAll()
		var err error
		rep, err = repairData(fsys, root)
		return err
	})
	if err != nil {
		return rep, err
	}
	_, err = PrepareAppDir()
	return rep, err
}

// DataDirOpen is the check the app makes (PrepareAppDir), for the service's
// regular look: nil when the data folder, its app folder and what's right
// in the data folder are administrators' only. Cheap: a few reads of
// access lists, nothing changed.
func DataDirOpen() error {
	root := paths.DataDir()
	if err := CheckAdminOnly(root); err != nil {
		return err
	}
	ents, err := readDirNames(root)
	if err != nil {
		return err
	}
	for _, n := range ents {
		if err := CheckAdminOnly(filepath.Join(root, n)); err != nil && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return err
		}
	}
	return nil
}

// winDataFS is dataFS on Windows: winRepairFS's handles (one name at a time,
// FILE_OPEN_REPARSE_POINT, backup intent), rooted at ProgramData.
type winDataFS struct {
	winRepairFS
}

// OpenRoot opens ProgramData (a plain folder; anyone may add to it, so it
// isn't required to be admin-only) and the data folder by its name in it.
func (f *winDataFS) OpenRoot(root string) (repairObj, error) {
	parent, name := filepath.Dir(root), filepath.Base(root)
	if !plainAbs(parent) || !plainName(name) {
		return nil, fmt.Errorf("%s isn't a plain path", root)
	}
	u, err := windows.UTF16PtrFromString(parent)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(u, windows.FILE_LIST_DIRECTORY|windows.FILE_TRAVERSE|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		allShare, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", parent, err)
	}
	f.above = append(f.above, h)
	if dir, redirect, err := kindOf(h); err != nil || !dir || redirect {
		return nil, fmt.Errorf("%s: not a plain folder (%v)", parent, err)
	}
	return f.openIn(h, root, name)
}

func (f *winDataFS) Open(dir repairObj, name string) (repairObj, error) {
	d := dir.(*winObj)
	return f.openIn(d.h, d.path+`\`+name, name)
}

func (f *winDataFS) TrustedOwner(obj repairObj) (bool, error) {
	sd, err := windows.GetSecurityInfo(obj.(*winObj).h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false, err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return false, fmt.Errorf("no owner (%v)", err)
	}
	return TrustedSID(owner.String()), nil
}

// Tighten rebuilds obj's access list from its own entries minus the ones
// KeepACE drops, keeping their order, flags and the folder's "doesn't
// inherit" mark, and sets it on the handle alone (SetKernelObjectSecurity:
// nothing is passed down by path). An owner other than the trusted accounts
// becomes Administrators. A missing access list (everyone may do anything)
// becomes SYSTEM and Administrators only.
func (f *winDataFS) Tighten(obj repairObj) (Tightened, error) {
	o := obj.(*winObj)
	var res Tightened
	cur, err := windows.GetSecurityInfo(o.h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return res, fmt.Errorf("read its permissions: %w", err)
	}
	owner, _, _ := cur.Owner()
	ctrl, _, _ := cur.Control()
	dacl, _, err := cur.DACL()
	if err != nil && !errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) {
		return res, fmt.Errorf("read its access list: %w", err)
	}
	res.Foreign = owner == nil || !TrustedSID(owner.String())
	var newACL *windows.ACL
	if dacl == nil {
		sd, err := windows.SecurityDescriptorFromString(adminOnlySDDL)
		if err != nil {
			return res, err
		}
		newACL, _, _ = sd.DACL()
		ctrl |= windows.SE_DACL_PROTECTED
		res.Opened = true
	} else {
		buf, dropped := keptACL(dacl)
		if dropped {
			newACL = (*windows.ACL)(unsafe.Pointer(&buf[0]))
			res.Opened = true
		}
	}
	if !res.Opened && !res.Foreign {
		return res, nil
	}
	sd, err := windows.NewSecurityDescriptor()
	if err != nil {
		return res, err
	}
	info := windows.SECURITY_INFORMATION(0)
	if newACL != nil {
		if err := sd.SetDACL(newACL, true, false); err != nil {
			return res, err
		}
		keep := windows.SECURITY_DESCRIPTOR_CONTROL(windows.SE_DACL_PROTECTED | windows.SE_DACL_AUTO_INHERITED)
		if err := sd.SetControl(keep, ctrl&keep); err != nil {
			return res, err
		}
		info |= windows.DACL_SECURITY_INFORMATION
	}
	if res.Foreign {
		admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
		if err != nil {
			return res, err
		}
		if err := sd.SetOwner(admins, false); err != nil {
			return res, err
		}
		info |= windows.OWNER_SECURITY_INFORMATION
	}
	if err := windows.SetKernelObjectSecurity(o.h, info, sd); err != nil {
		return res, fmt.Errorf("set its owner and permissions: %w", err)
	}
	// What it has now must be administrators' only.
	after, err := windows.GetSecurityInfo(o.h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return res, err
	}
	aOwner, _, _ := after.Owner()
	adacl, _, err := after.DACL()
	if err != nil || adacl == nil || aOwner == nil {
		return res, fmt.Errorf("no owner or access list after the repair (%v)", err)
	}
	aces, err := readACEs(adacl)
	if err != nil {
		return res, err
	}
	if w := UntrustedWriters(aOwner.String(), aces); len(w) > 0 {
		return res, fmt.Errorf("still changeable by %s", strings.Join(w, ", "))
	}
	return res, nil
}

// keptACL is acl without the entries KeepACE drops (entries of a kind this
// doesn't read are kept, except object allow entries, which are dropped:
// none belong on a file), as a new ACL in a buffer; dropped says whether
// any went.
func keptACL(acl *windows.ACL) ([]byte, bool) {
	var body []byte
	n, dropped := uint16(0), false
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var a *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &a) != nil {
			continue
		}
		raw := unsafe.Slice((*byte)(unsafe.Pointer(a)), a.Header.AceSize)
		keep := true
		if allow, ok := ACEKind(a.Header.AceType); ok {
			sid := (*windows.SID)(unsafe.Pointer(&a.SidStart)).String()
			keep = KeepACE(ACE{Allow: allow, Mask: uint32(a.Mask), SID: sid})
		} else if a.Header.AceType == 0x5 || a.Header.AceType == 0xB { // object allow, callback object allow
			keep = false
		}
		if !keep {
			dropped = true
			continue
		}
		body = append(body, raw...)
		n++
	}
	size := 8 + len(body)
	size = (size + 3) &^ 3
	buf := make([]byte, size)
	buf[0] = *(*byte)(unsafe.Pointer(acl)) // its revision
	*(*uint16)(unsafe.Pointer(&buf[2])) = uint16(size)
	*(*uint16)(unsafe.Pointer(&buf[4])) = n
	copy(buf[8:], body)
	return buf, dropped
}

// Remove deletes the entry name in dir (a link, or a file's second name):
// opened itself (FILE_OPEN_REPARSE_POINT), checked again, then marked for
// deletion on the handle. What it leads to is never opened.
func (f *winDataFS) Remove(dir repairObj, name string) error {
	d := dir.(*winObj)
	h, err := ntOpenAt(d.h, name, windows.DELETE|windows.FILE_READ_ATTRIBUTES, allShare)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	isDir, redirect, err := kindOf(h)
	if err != nil {
		return err
	}
	if !redirect {
		var fi windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
			return err
		}
		if isDir || fi.NumberOfLinks < 2 {
			return errors.New("not a link any more")
		}
	}
	del := uint32(1)
	return windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, (*byte)(unsafe.Pointer(&del)), 4)
}

// readDirNames lists a folder's names (by path: only for the cheap check).
func readDirNames(dir string) ([]string, error) {
	f, err := windows.UTF16PtrFromString(filepath.Join(dir, "*"))
	if err != nil {
		return nil, err
	}
	var fd windows.Win32finddata
	h, err := windows.FindFirstFile(f, &fd)
	if err != nil {
		return nil, err
	}
	defer windows.FindClose(h)
	var out []string
	for {
		n := windows.UTF16ToString(fd.FileName[:])
		if n != "." && n != ".." {
			out = append(out, n)
		}
		if len(out) > 256 {
			break
		}
		if windows.FindNextFile(h, &fd) != nil {
			break
		}
	}
	return out, nil
}
