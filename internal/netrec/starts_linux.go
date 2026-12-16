package netrec

// Linux's record of process starts: which process started which, heard
// from the kernel's process connector (a netlink socket root can ask for
// every fork and exit). Linux keeps no such record itself: once a parent
// exits, its children are handed to init (or a "subreaper") and nothing
// says who started them. ABA needs to know that to freeze what a caught
// program left running behind it (engine's detached.go).
//
// Its times are since this boot (CLOCK_BOOTTIME), the scale /proc gives a
// process's start on, so no clock change can move them: see NewStarts.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

const (
	procCnMcastListen = 1
	procCnMcastIgnore = 2
)

// sinceBoot is CLOCK_BOOTTIME now, as a time on the start record's clock.
func sinceBoot() time.Time {
	var ts unix.Timespec
	unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts)
	return BootClock(time.Duration(ts.Nano()))
}

// BootClock is a time since boot on the start record's clock.
func BootClock(d time.Duration) time.Time { return time.Unix(0, 0).Add(d) }

// NewStarts makes an empty start record on Linux's clock (see BootClock).
func NewStarts() *Record { return NewWithClock(sinceBoot) }

// WatchStarts keeps r, made by NewStarts, from the process connector until
// ctx ends. It returns an error when it can't (no connector: a container
// outside the host's network namespace, a kernel built without it). look
// (nil: none) is asked, the moment a process runs a program, which program
// and with what command line: so one that ends within a millisecond is
// still named (see Record.Execed).
func WatchStarts(ctx context.Context, r *Record, logf func(string, ...any), look func(pid uint32) (image, cmdline string)) error {
	return WatchStartsSeen(ctx, r, logf, look, nil)
}

// WatchStartsSeen is WatchStarts, and seen (nil: none) is also asked, the
// moment a process runs a program, what it is as it starts (see
// Record.ExecSeen).
func WatchStartsSeen(ctx context.Context, r *Record, logf func(string, ...any), look func(pid uint32) (image, cmdline string), seen func(pid uint32) procinfo.Exec) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_CONNECTOR)
	if err != nil {
		r.Stopped(sinceBoot(), "the kernel's process connector isn't available")
		return err
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: cnIdxProc}); err != nil {
		r.Stopped(sinceBoot(), "the kernel's process connector isn't available")
		return err
	}
	tv := unix.NsecToTimeval(int64(time.Second))
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4<<20)
	if err := sendOp(fd, procCnMcastListen); err != nil {
		r.Stopped(sinceBoot(), "the kernel's process connector isn't available")
		return err
	}
	defer sendOp(fd, procCnMcastIgnore)

	// What runs already, then the record is on: a fork heard meanwhile is
	// the same process, heard twice (Started keeps one).
	began := sinceBoot()
	if snap, err := procinfo.Snapshot(); err == nil {
		for pid, e := range snap {
			if d, ok := procinfo.SinceBoot(e.CreateTime); ok {
				r.Started(pid, e.PPID, BootClock(d), procinfo.FullExe(e))
			}
		}
	}
	if seen != nil {
		// Everything running now has no on-time look: note which of them
		// run the file at their name (only for the deleted-name rule).
		procinfo.NoteRunningAtName()
	}
	r.Began(began, nil)
	logf("start record: hearing which program starts which from the kernel's process connector")

	h := &execHandler{r: r, look: look, seen: seen, name: ExecName, now: sinceBoot, logf: logf}
	if seen != nil {
		h.atName = procinfo.NoteAtName
	}
	buf := make([]byte, 64<<10)
	last := began
	prune := time.Now()
	for ctx.Err() == nil {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		switch {
		case errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.ENOBUFS):
			// The kernel dropped some: who started what in between can't be
			// sure (Lineage and Offspring say less from then).
			now := sinceBoot()
			r.Lost(last, now, "the kernel dropped process reports")
			last = now
			continue
		case err != nil:
			r.Stopped(sinceBoot(), "the process connector failed")
			return fmt.Errorf("process connector: %w", err)
		}
		// The events' times are on the monotonic clock, which stops while
		// the machine sleeps; the record's is the boot clock, which doesn't.
		var mono, boot unix.Timespec
		unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono)
		unix.ClockGettime(unix.CLOCK_BOOTTIME, &boot)
		slept := time.Duration(boot.Nano() - mono.Nano())
		for _, ev := range procEvents(buf[:n]) {
			at := BootClock(time.Duration(ev.At) + slept)
			switch {
			case ev.Fork:
				r.Started(ev.PID, ev.Parent, at, "")
			case ev.Exec:
				h.exec(ev.PID, at)
			default:
				r.Exited(ev.PID, time.Time{}, at)
			}
			last = at
		}
		if time.Since(prune) > time.Minute {
			prune = time.Now()
			r.Prune()
		}
	}
	r.Stopped(sinceBoot(), "ABA's service is stopping")
	return ctx.Err()
}

// ExecImage is the program the process pid runs, from /proc, read the
// moment its exec is reported ("" once it has ended): the quick look
// WatchStarts' look is made of (a file deleted since keeps its path).
func ExecImage(pid uint32) string {
	p, err := os.Readlink("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/exe")
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(p, " (deleted)")
}

// ExecName is the short name the process pid gave itself (its comm), ""
// once it's gone: still there a moment after it ends, until what started
// it collects its exit. A hint only, never its program: any program can
// call itself anything.
func ExecName(pid uint32) string {
	b, err := os.ReadFile("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/comm")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// sendOp tells the connector to start (or stop) sending process events.
func sendOp(fd int, op uint32) error {
	const total = unix.NLMSG_HDRLEN + cnMsgLen + 4
	b := make([]byte, total)
	le := binary.LittleEndian
	le.PutUint32(b[0:], total)
	le.PutUint16(b[4:], unix.NLMSG_DONE)
	c := b[unix.NLMSG_HDRLEN:]
	le.PutUint32(c[0:], cnIdxProc)
	le.PutUint32(c[4:], cnValProc)
	le.PutUint16(c[16:], 4)
	le.PutUint32(c[cnMsgLen:], op)
	return unix.Sendto(fd, b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
}
