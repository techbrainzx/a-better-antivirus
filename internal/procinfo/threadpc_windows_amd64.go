package procinfo

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// ThreadPC is where thread tid of pid is running right now: it's suspended
// for the moment it takes to read that, and let go at once (what a
// debugger does). For the stall watch, about the service only, and only
// while the service is stalled. Never a protected process's (see Protected;
// the watch is a process of its own, so the service isn't one to it).
func ThreadPC(pid, tid uint32) (uint64, bool) {
	h, ok := openThreadOf(pid, tid, 0, windows.THREAD_SUSPEND_RESUME|windows.THREAD_GET_CONTEXT)
	if !ok {
		return 0, false
	}
	defer windows.CloseHandle(h)
	if r, _, _ := procSuspendThread.Call(uintptr(h)); r == 0xFFFFFFFF {
		return 0, false
	}
	defer windows.ResumeThread(h)
	buf := make([]byte, ctxSize+16)
	off := (16 - int(uintptr(unsafe.Pointer(&buf[0]))&15)) & 15
	ctx := buf[off : off+ctxSize]
	*(*uint32)(unsafe.Pointer(&ctx[ctxFlagsOffset])) = ctxControlFlags
	if r, _, _ := procGetThreadContext.Call(uintptr(h), uintptr(unsafe.Pointer(&ctx[0]))); r == 0 {
		return 0, false
	}
	return le64(ctx, ctxPCOffset), true
}
