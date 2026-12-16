package fanwatch

import (
	"encoding/binary"

	"golang.org/x/sys/unix"
)

// Handle is a hold on the process that opened a bait (a pidfd): it names
// that process and no other, even once the process has quit and its number
// is another program's. A number alone doesn't: Linux counts start times in
// 10 ms steps, and a number can change hands within one (test 2026-12-10: a
// sleep got cat's number 4.7 ms after cat quit).
//
// From the kernel with the event where it can give one (FAN_REPORT_PIDFD,
// Linux 5.15+: exact even for an open that wasn't held), else opened by the
// watcher while the opener is held inside its open (exact too: a held
// process can't have quit).
type Handle struct{ fd int }

// Alive reports whether the process is still there (not yet reaped: while
// it is, its number is nobody else's).
func (h *Handle) Alive() bool {
	return h != nil && unix.PidfdSendSignal(h.fd, 0, nil, 0) == nil
}

// Dup is a handle of its own on the same process, for keeping after the
// watcher has closed its one (Event.Proc is closed once OnOpen returns).
func (h *Handle) Dup() (*Handle, error) {
	fd, err := unix.FcntlInt(uintptr(h.fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return &Handle{fd: fd}, nil
}

// Close lets go of the process.
func (h *Handle) Close() {
	if h != nil && h.fd >= 0 {
		unix.Close(h.fd)
		h.fd = -1
	}
}

// Open is a handle on the process with number pid now (pidfd_open). Exact
// only while that process can't quit: held inside its open, or frozen.
func Open(pid uint32) (*Handle, error) {
	fd, err := unix.PidfdOpen(int(pid), 0)
	if err != nil {
		return nil, err
	}
	return &Handle{fd: fd}, nil
}

// noPidfd: what pidfdOf finds when the kernel gave no pidfd record.
const noPidfd = -100

// pidfdOf is the pidfd the kernel put in an event's info records (the bytes
// after its metadata), FAN_NOPIDFD when the process had already exited by
// the time the event was read, FAN_EPIDFD when the kernel couldn't make
// one, noPidfd when there's no such record.
func pidfdOf(info []byte) int32 {
	for len(info) >= 4 {
		typ, n := info[0], int(binary.NativeEndian.Uint16(info[2:]))
		if n < 4 || n > len(info) {
			break
		}
		if typ == unix.FAN_EVENT_INFO_TYPE_PIDFD && n >= 8 {
			return int32(binary.NativeEndian.Uint32(info[4:]))
		}
		info = info[n:]
	}
	return noPidfd
}
