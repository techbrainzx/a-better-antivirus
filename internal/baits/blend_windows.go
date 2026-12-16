package baits

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/winsec"
)

// A bait's tripwire on Windows is an audit rule on the file (see
// winsec.SetBaitAudit): reads of it land in the Security event log.

// SetTripwire puts the tripwire on a bait file. Requires admin.
func SetTripwire(path string) error { return winsec.SetBaitAudit(path) }

// HasTripwire reports whether the file still has its tripwire.
func HasTripwire(path string) (bool, error) { return winsec.HasBaitAudit(path) }

// ClearTripwire takes the tripwire off again.
func ClearTripwire(path string) error { return winsec.ClearAudit(path) }

func getTimes(path string) (created, written time.Time, ok bool) {
	var d windows.Win32FileAttributeData
	p, err := windows.UTF16PtrFromString(path)
	if err != nil || windows.GetFileAttributesEx(p, windows.GetFileExInfoStandard, (*byte)(unsafe.Pointer(&d))) != nil {
		return created, written, false
	}
	return time.Unix(0, d.CreationTime.Nanoseconds()), time.Unix(0, d.LastWriteTime.Nanoseconds()), true
}
