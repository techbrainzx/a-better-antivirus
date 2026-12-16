package procinfo

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// KillExact ends process pid only if it's still the one asked about: the
// same start (createTime, as CreateTime gives it) and the same program
// (image, as the kernel names it now, never a remembered one). macOS has no
// handle to hold a process by, so the check comes right before the kill;
// its process numbers go up and only come round again after 99999, so one
// changing hands in that moment would take tens of thousands of starts.
func KillExact(pid uint32, createTime int64, image string) error {
	if coreProcess(pid) || pid == uint32(os.Getpid()) {
		return fmt.Errorf("refusing to end pid %d", pid)
	}
	if createTime == 0 || image == "" {
		return ErrNotSame
	}
	if ct, err := CreateTime(pid); err != nil || ct != createTime {
		return ErrNotSame
	}
	buf := make([]byte, 4*maxPath)
	if _, err := procInfo(procInfoCallPidinfo, int(pid), procPidPathInfo, 0, buf); err != nil || cstring(buf) != image {
		return ErrNotSame
	}
	if err := unix.Kill(int(pid), unix.SIGKILL); err != nil {
		return err
	}
	frozenMu.Lock()
	delete(frozen, pid)
	frozenMu.Unlock()
	pidCall(unix.SYS_PID_RESUME, pid, 0)
	return nil
}

// Critical: launchd (pid 1) and the kernel, by number, and macOS's core
// processes (coreProcess).
func Critical(pid uint32) bool { return coreProcess(pid) }

// SignalIf sends sig to process pid only if ok (which looks at the
// process, by its number) says it's the one. macOS has no handle to hold
// a process by: ok right before the kill (see KillExact for why a number
// changing hands in that moment isn't a worry). It reports whether the
// signal went.
func SignalIf(pid uint32, sig unix.Signal, ok func() bool) (bool, error) {
	if systemPID(pid) || pid == uint32(os.Getpid()) {
		return false, fmt.Errorf("refusing to signal pid %d", pid)
	}
	if !ok() {
		return false, nil
	}
	err := unix.Kill(int(pid), sig)
	if err == unix.ESRCH {
		return false, nil
	}
	return err == nil, err
}

// RunsImage reports whether process pid runs the program at path now, as
// the kernel names its file (never a remembered one).
func RunsImage(pid uint32, path string) bool {
	img, ok := ImageNow(pid)
	return ok && img == path
}

// ImageNow is the file process pid runs, as the kernel names it now (no
// remembered one for a process that ended: see ImagePath).
func ImageNow(pid uint32) (string, bool) {
	buf := make([]byte, 4*maxPath)
	if _, err := procInfo(procInfoCallPidinfo, int(pid), procPidPathInfo, 0, buf); err != nil {
		return "", false
	}
	img := cstring(buf)
	return img, img != ""
}
