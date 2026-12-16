package winsec

// The audit rule on a Discord app's modules folder (see the client):
// every file and folder below it inherits "audit writing data, by
// Everyone", so a program that rewrites Discord's startup file, or makes a
// module folder of its own with one in it (Raid), is named in the Security
// log with its process ID. Nothing below the modules folder is written while
// Discord runs: only Discord's own updater, when it installs a module.
//
// Like the flight recorder's rule (recorder_windows.go), it's added to
// whatever audit rules the folder has, never on the folder itself
// (INHERIT_ONLY), and recognised as ABA's by its exact shape (that mask,
// those flags, Everyone), so removing it takes only it.

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// ClientAuditMask is what's audited below a modules folder: writing a
// file's data (on a folder the same bits are adding a file or a folder).
const ClientAuditMask = fileWriteData | fileAppendData

const clientInherit = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE | windows.INHERIT_ONLY_ACE

// pluginInherit is the shape of the rule on a client mod's plugins folder
// (the plugin directory): the same, but on the folder itself
// too, so a plugin moved into the folder (a rename: adding a file to the
// folder, not writing one) names its mover as well.
const pluginInherit = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE

// clientACEs lists the indexes of ABA's client rules in acl, of either
// shape.
func clientACEs(acl *windows.ACL) []uint32 { return clientACEsOf(acl, 0) }

// clientACEsOf lists the indexes of ABA's client rules in acl of the shape
// whose flags are inherit (clientInherit or pluginInherit; 0: either).
func clientACEsOf(acl *windows.ACL, inherit uint8) []uint32 {
	if acl == nil {
		return nil
	}
	everyone, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		return nil
	}
	var out []uint32
	n := aclAceCount(acl)
	for i := uint32(0); i < n; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil {
			continue
		}
		if ace.Header.AceType != systemAuditAceType || uint32(ace.Mask) != ClientAuditMask {
			continue
		}
		flags := ace.Header.AceFlags
		if flags&pluginInherit != pluginInherit || flags&windows.NO_PROPAGATE_INHERIT_ACE != 0 ||
			flags&successfulAccessAceFlag == 0 || flags&windows.INHERITED_ACE != 0 {
			continue
		}
		if inherit != 0 && flags&windows.INHERIT_ONLY_ACE != inherit&windows.INHERIT_ONLY_ACE {
			continue
		}
		if (*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(everyone) {
			out = append(out, i)
		}
	}
	return out
}

// HasClientAudit reports whether ABA's client rule is on dir.
func HasClientAudit(dir string) (bool, error) {
	sacl, _, err := folderSACL(dir)
	if err != nil {
		return false, err
	}
	return len(clientACEs(sacl)) > 0, nil
}

// HasPluginAudit reports whether ABA's plugin-folder rule is on dir.
func HasPluginAudit(dir string) (bool, error) {
	sacl, _, err := folderSACL(dir)
	if err != nil {
		return false, err
	}
	return len(clientACEsOf(sacl, pluginInherit)) > 0, nil
}

// SetClientAudit adds ABA's client rule to dir (if it isn't there), keeping
// any audit rules the folder has. Windows passes it on to everything below
// dir, there now and made later.
func SetClientAudit(dir string) error { return setClientAudit(dir, clientInherit) }

// SetPluginAudit adds ABA's plugin-folder rule to dir: the client rule, on
// the folder itself as well. ClearClientAudit takes it off.
func SetPluginAudit(dir string) error { return setClientAudit(dir, pluginInherit) }

func setClientAudit(dir string, inherit uint8) error {
	sacl, _, err := folderSACL(dir)
	if err != nil {
		return err
	}
	if len(clientACEsOf(sacl, inherit)) > 0 {
		return nil
	}
	everyone, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		return err
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: ClientAuditMask,
		AccessMode:        windows.SET_AUDIT_SUCCESS,
		Inheritance:       uint32(inherit),
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(everyone),
		},
	}}, sacl)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.SACL_SECURITY_INFORMATION, nil, nil, nil, acl)
}

// ClearClientAudit removes ABA's client rules (either shape) from dir (and
// so from what's below it), and nothing else.
func ClearClientAudit(dir string) error {
	sacl, _, err := folderSACL(dir)
	if err != nil {
		return err
	}
	idx := clientACEs(sacl)
	if len(idx) == 0 {
		return nil
	}
	size := *(*uint16)(unsafe.Add(unsafe.Pointer(sacl), 2))
	buf := make([]uint64, (int(size)+7)/8)
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), int(size)), unsafe.Slice((*byte)(unsafe.Pointer(sacl)), int(size)))
	acl := (*windows.ACL)(unsafe.Pointer(&buf[0]))
	for i := len(idx) - 1; i >= 0; i-- {
		if r, _, e := procDeleteAce.Call(uintptr(unsafe.Pointer(acl)), uintptr(idx[i])); r == 0 {
			return e
		}
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.SACL_SECURITY_INFORMATION, nil, nil, nil, acl)
}
