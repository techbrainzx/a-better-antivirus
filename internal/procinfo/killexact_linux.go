package procinfo

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// KillExact ends process pid only if it's still the one asked about: the
// same start (createTime, as CreateTime gives it) and the same program
// (image, as ImagePath gives it). The process is held by a pidfd from
// before the check, and signalled through it, so its number can't change
// hands between the check and the end (kernels before 5.3 have no pidfd:
// there, a check right before an ordinary kill).
func KillExact(pid uint32, createTime int64, image string) error {
	if coreProcess(pid) || pid == uint32(os.Getpid()) {
		return fmt.Errorf("refusing to end pid %d", pid)
	}
	if createTime == 0 || image == "" {
		return ErrNotSame
	}
	pfd, err := unix.PidfdOpen(int(pid), 0)
	if err != nil && !errors.Is(err, unix.ENOSYS) {
		return err
	}
	if pfd >= 0 && err == nil {
		defer unix.Close(pfd)
	}
	if ct, err := CreateTime(pid); err != nil || ct != createTime {
		return ErrNotSame
	}
	if img, err := ImagePath(pid); err != nil || img != image {
		return ErrNotSame
	}
	if err == nil && pfd >= 0 {
		err = unix.PidfdSendSignal(pfd, unix.SIGKILL, nil, 0)
	} else {
		err = unix.Kill(int(pid), unix.SIGKILL)
	}
	if err == nil {
		os.Remove(originFile(pid, createTime))
	}
	return err
}

// Critical: init and the kernel's threads (by number) and systemd's own
// processes (coreProcess).
func Critical(pid uint32) bool { return coreProcess(pid) }

// pidfdOff: tests take the way of kernels without pidfd.
var pidfdOff bool

// SignalIf sends sig to process pid only if ok (which looks at the
// process, by its number) says it's the one: the process is held by a
// pidfd from before ok looks and signalled through it, so a number that
// changes hands in between (the process ended, and a new one got it) is
// never signalled. Kernels before 5.3 have no pidfd: there, ok right
// before an ordinary kill. It reports whether the signal went.
func SignalIf(pid uint32, sig unix.Signal, ok func() bool) (bool, error) {
	if systemPID(pid) || pid == uint32(os.Getpid()) {
		return false, fmt.Errorf("refusing to signal pid %d", pid)
	}
	pfd := -1
	if !pidfdOff {
		fd, err := unix.PidfdOpen(int(pid), 0)
		switch {
		case err == nil:
			pfd = fd
			defer unix.Close(pfd)
		case errors.Is(err, unix.ESRCH):
			return false, nil // (gone already)
		case !errors.Is(err, unix.ENOSYS) && !errors.Is(err, unix.EPERM):
			return false, err
		}
	}
	if !ok() {
		return false, nil
	}
	var err error
	if pfd >= 0 {
		err = unix.PidfdSendSignal(pfd, sig, nil, 0)
	} else {
		err = unix.Kill(int(pid), sig)
	}
	if errors.Is(err, unix.ESRCH) {
		return false, nil // it ended meanwhile: nobody else is signalled
	}
	return err == nil, err
}
