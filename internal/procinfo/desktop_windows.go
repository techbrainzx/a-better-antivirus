package procinfo

import (
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	deskQuery     = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtQueryObject")
	deskUser32    = windows.NewLazySystemDLL("user32.dll")
	threadDesktop = deskUser32.NewProc("GetThreadDesktop")
	desktopInfo   = deskUser32.NewProc("GetUserObjectInformationW")
)

// ThreadDesktop returns the name Windows assigns to the app's first thread.
// The service asks from a helper in the same interactive session. An empty
// answer is inconclusive, including when the thread hasn't joined a desktop.
func ThreadDesktop(pid uint32, created int64) string {
	var own, target uint32
	if pid == 0 || created == 0 || windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &own) != nil ||
		own == 0 || windows.ProcessIdToSessionId(pid, &target) != nil || target != own {
		return ""
	}
	ps, err := SystemProcesses(func(p uint32) bool { return p == pid })
	if err != nil || len(ps) != 1 || ps[0].CreateTime != created || len(ps[0].Threads) == 0 {
		return ""
	}
	t := ps[0].Threads[0]
	if t.TID == 0 || t.CreateTime == 0 {
		return ""
	}
	h, ok := openThreadOf(pid, t.TID, t.CreateTime, windows.SYNCHRONIZE)
	if !ok {
		return ""
	}
	defer windows.CloseHandle(h)
	// GetThreadDesktop lends the handle. It must not be closed.
	desk, _, _ := threadDesktop.Call(uintptr(t.TID))
	if desk == 0 {
		return ""
	}
	const uoiName = 2
	var name [512]uint16
	var size uint32
	if r, _, _ := desktopInfo.Call(desk, uoiName, uintptr(unsafe.Pointer(&name[0])), unsafe.Sizeof(name), uintptr(unsafe.Pointer(&size))); r == 0 {
		return ""
	}
	// Obtain the station before the lifetime check too. A desktop's short
	// name (including Default) isn't unique across window stations.
	qualified := desktopObjectName(desk, own, windows.UTF16ToString(name[:]))
	// A thread ID may already refer to a different process after exit.
	if event, err := windows.WaitForSingleObject(h, 0); err != nil || event != uint32(windows.WAIT_TIMEOUT) {
		return ""
	}
	d := windows.UTF16ToString(name[:])
	if strings.TrimSpace(d) != d || strings.ContainsAny(d, "\\\r\n") {
		return ""
	}
	if qualified != "" {
		return qualified
	}
	return d
}

// Prefer the complete object name if this Windows build exposes it. Match
// both the helper's session and the independently read short desktop name.
// Older systems that only supply a short name keep the existing fallback.
func desktopObjectName(handle uintptr, session uint32, short string) string {
	var data struct {
		name windows.NTUnicodeString
		buf  [1024]uint16
	}
	var n uint32
	status, _, _ := deskQuery.Call(handle, 1, uintptr(unsafe.Pointer(&data)), unsafe.Sizeof(data), uintptr(unsafe.Pointer(&n)))
	if status != 0 || data.name.Buffer != &data.buf[0] || data.name.Length%2 != 0 || int(data.name.Length) > len(data.buf)*2 {
		return ""
	}
	path := windows.UTF16ToString(data.buf[:data.name.Length/2])
	prefix := "\\Sessions\\" + strconv.FormatUint(uint64(session), 10) + "\\Windows\\WindowStations\\"
	if len(path) <= len(prefix) || !strings.EqualFold(path[:len(prefix)], prefix) {
		return ""
	}
	station, d, ok := strings.Cut(path[len(prefix):], "\\")
	if !ok || station == "" || strings.ContainsAny(station, "\r\n") || !strings.EqualFold(d, short) {
		return ""
	}
	return station + "\\" + d
}
