package procinfo

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procGetSystemTimes = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetSystemTimes")

// SystemBusy is the time every processor together has spent on anything but
// idling since the computer started (compare two readings). One call, cheap
// enough for every heartbeat; false when it can't be read.
func SystemBusy() (time.Duration, bool) {
	var idle, kernel, user windows.Filetime
	if r, _, _ := procGetSystemTimes.Call(uintptr(unsafe.Pointer(&idle)), uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&user))); r == 0 {
		return 0, false
	}
	ft := func(f windows.Filetime) int64 { return int64(f.HighDateTime)<<32 | int64(f.LowDateTime) }
	return time.Duration(ft(kernel)+ft(user)-ft(idle)) * 100, true // (kernel time includes idle)
}
