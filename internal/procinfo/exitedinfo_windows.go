package procinfo

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ExitedInfo is what is still known of pid when it has exited while
// another process still holds it open (CreateProcess's caller keeps a
// handle to what it started, until it closes it): Windows keeps the
// process's books, its start and its program's kernel name, though its
// program can't be read the usual way any more. ok false for a process
// that's running, or that's gone.
func ExitedInfo(pid uint32) (ExitedProcess, bool) {
	h, err := open(pid, windows.PROCESS_QUERY_LIMITED_INFORMATION)
	if err != nil {
		return ExitedProcess{}, false
	}
	defer windows.CloseHandle(h)
	if !hasExited(h) {
		return ExitedProcess{}, false
	}
	var c, e, k, u windows.Filetime
	if err := windows.GetProcessTimes(h, &c, &e, &k, &u); err != nil {
		return ExitedProcess{}, false
	}
	return ExitedProcess{CreateTime: int64(c.HighDateTime)<<32 | int64(c.LowDateTime), Image: exitedImage(h)}, true
}

// hasExited reports whether the process h is has exited (its exit code is
// set: STILL_ACTIVE until then).
func hasExited(h windows.Handle) bool {
	var code uint32
	return windows.GetExitCodeProcess(h, &code) == nil && code != 259
}

// exitedImage is the program of the exited process h is, as the kernel
// still names it (\Device\HarddiskVolume3\…, made a drive path): the
// usual way to ask (QueryFullProcessImageName) fails once it has exited.
func exitedImage(h windows.Handle) string {
	buf := make([]byte, 2048)
	var n uint32
	if windows.NtQueryInformationProcess(h, windows.ProcessImageFileName, unsafe.Pointer(&buf[0]), uint32(len(buf)), &n) != nil {
		return ""
	}
	us := (*windows.NTUnicodeString)(unsafe.Pointer(&buf[0]))
	if us.Buffer == nil || us.Length == 0 {
		return ""
	}
	return DrivePath(windows.UTF16ToString(unsafe.Slice(us.Buffer, us.Length/2)))
}

// LiveCreateTime is CreateTime for a process that's running: one that has
// exited but is still on the books (its starter holds it) has none, as a
// zombie has none on Linux and macOS. What the engine goes by (the
// service's CreateTime): test beta.19, findstr.exe that had exited looked
// alive and unreadable, and was never judged as a reader that had exited.
func LiveCreateTime(pid uint32) (int64, error) {
	h, err := open(pid, windows.PROCESS_QUERY_LIMITED_INFORMATION)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(h)
	var c, e, k, u windows.Filetime
	if err := windows.GetProcessTimes(h, &c, &e, &k, &u); err != nil {
		return 0, err
	}
	if hasExited(h) {
		return 0, errExitedHeld
	}
	return int64(c.HighDateTime)<<32 | int64(c.LowDateTime), nil
}

var errExitedHeld = errors.New("the process has exited (another program still holds it)")
