package paths

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// Other writers or a reader finishing a close can briefly hold the destination.
// Retry only the rename, never remove or truncate the existing file.
func replacePrivateFile(tmp, dest string) error {
	ownedByAdministrators(tmp)
	for delay := time.Millisecond; ; delay *= 2 {
		err := os.Rename(tmp, dest)
		if delay > 32*time.Millisecond || (!errors.Is(err, windows.ERROR_ACCESS_DENIED) && !errors.Is(err, windows.ERROR_SHARING_VIOLATION)) {
			return err
		}
		time.Sleep(delay)
	}
}

// ownedByAdministrators gives a file an administrator made the
// Administrators group as its owner (as one SYSTEM or a default-policy
// administrator makes is): with the policy "default owner: object creator",
// it would be the administrator's own account's, and ABA's checks of its
// data folder (CheckAdminOnly) keep only what SYSTEM, the Administrators
// group or Windows' installer owns. A program without administrator rights
// can't, and needn't: nothing is changed then.
func ownedByAdministrators(path string) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return
	}
	if o, _, _ := sd.Owner(); o == nil || o.IsWellKnown(windows.WinLocalSystemSid) || o.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return
	}
	ba, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return
	}
	windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, ba, nil, nil, nil)
}
