package procinfo

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// processBreakOnTermination is the NtQueryInformationProcess class that
// says whether a process is critical (the system stops if it ends).
const processBreakOnTermination = 29

// KillExact ends process pid only if it's still the one asked about: the
// same start (createTime, as CreateTime gives it) and the same program
// (image). One handle is opened, everything is checked through it and the
// process is ended through it, so the number can't change hands between the
// check and the end. A critical process is never ended (ErrCritical).
func KillExact(pid uint32, createTime int64, image string) error {
	if pid <= 4 || pid == uint32(os.Getpid()) {
		return fmt.Errorf("refusing to end pid %d", pid)
	}
	if createTime == 0 || image == "" {
		return ErrNotSame
	}
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	var c, e, k, u windows.Filetime
	if err := windows.GetProcessTimes(h, &c, &e, &k, &u); err != nil {
		return err
	}
	if int64(c.HighDateTime)<<32|int64(c.LowDateTime) != createTime {
		return ErrNotSame
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return err
	}
	if !strings.EqualFold(windows.UTF16ToString(buf[:n]), image) {
		return ErrNotSame
	}
	if criticalHandle(h) {
		return ErrCritical
	}
	return windows.TerminateProcess(h, 0xF1)
}

// Critical reports whether pid is a critical process: one whose end stops
// Windows (smss, csrss, wininit, services and the like mark themselves so).
func Critical(pid uint32) bool {
	h, err := open(pid, windows.PROCESS_QUERY_LIMITED_INFORMATION)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	return criticalHandle(h)
}

func criticalHandle(h windows.Handle) bool {
	var v uint32
	var n uint32
	if err := windows.NtQueryInformationProcess(h, processBreakOnTermination, unsafe.Pointer(&v), uint32(unsafe.Sizeof(v)), &n); err != nil {
		return false
	}
	return v != 0
}

// coreImages are Windows' own processes that every session or the whole
// system runs on: frozen, the screen, the sign-in or all of Windows stops
// with them (the test, round 4: csrss, winlogon, dwm and fontdrvhost frozen
// with a hidden Edge, the screen stuck until they were let go).
var coreImages = map[string]bool{"smss.exe": true, "csrss.exe": true, "wininit.exe": true, "winlogon.exe": true,
	"services.exe": true, "lsass.exe": true, "lsaiso.exe": true, "dwm.exe": true, "fontdrvhost.exe": true, "logonui.exe": true}

// WindowsCore reports whether pid is one of Windows' own core processes:
// the idle process, the kernel, a critical process (see Critical), or one
// of coreImages run from System32. ABA never freezes or ends one, whatever
// tree it's found in.
func WindowsCore(pid uint32) bool {
	if pid == 0 || pid == 4 {
		return true
	}
	h, err := open(pid, windows.PROCESS_QUERY_LIMITED_INFORMATION)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	if criticalHandle(h) {
		return true
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return false
	}
	return coreImage(windows.UTF16ToString(buf[:n]))
}

// coreImage: img is one of coreImages in System32.
func coreImage(img string) bool {
	sys, err := windows.GetSystemDirectory()
	if err != nil || sys == "" {
		return false
	}
	dir, base := filepath.Split(img)
	return coreImages[strings.ToLower(base)] && strings.EqualFold(filepath.Clean(dir), filepath.Clean(sys))
}
