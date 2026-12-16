package engine

import (
	"strings"

	"golang.org/x/sys/windows"
)

// onNetwork reports whether p is somewhere other than a drive of this
// computer's own: a share (\\server\share), or a drive letter the service
// doesn't know as a local disk (a network drive the person mapped is
// theirs alone: the service sees no such drive). Copying there sends the
// files over the network, though the system does the sending, not the
// command (see typedtwice.go's copies).
func onNetwork(p string) bool {
	if strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, `//`) {
		return true
	}
	if len(p) < 3 || p[1] != ':' || (p[2] != '\\' && p[2] != '/') {
		return false // (relative: in the command's own folder, looked at by name only)
	}
	r, err := windows.UTF16PtrFromString(p[:2] + `\`)
	if err != nil {
		return true
	}
	switch windows.GetDriveType(r) {
	case windows.DRIVE_FIXED, windows.DRIVE_REMOVABLE, windows.DRIVE_CDROM:
		return false
	}
	return true
}
