package procinfo

import "golang.org/x/sys/windows"

// Exited reports whether pid's process has exited, or is exiting, while
// Windows still keeps it because some program holds it open (the one that
// started it, usually): it then still has its start time, but no longer
// says its program (test 2026-12-10: findstr.exe started by a program that
// waited on it). False when it's running, or can't be looked at.
func Exited(pid uint32) bool {
	h, err := open(pid, windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	if ev, err := windows.WaitForSingleObject(h, 0); err == nil && ev == windows.WAIT_OBJECT_0 {
		return true
	}
	var code uint32
	return windows.GetExitCodeProcess(h, &code) == nil && code != 259 // STILL_ACTIVE
}
