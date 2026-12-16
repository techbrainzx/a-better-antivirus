package procinfo

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// MarkSockets gives every network socket the processes pids have open the
// firewall mark mark (SO_MARK), through a copy of each socket taken with
// pidfd_getfd: the mark is the socket's own, so every packet it sends from
// then on carries it, and a firewall rule for the mark stops a connection
// that was open before any rule for the program was in place. It counts the
// sockets marked. Needs Linux 5.6 (pidfd_getfd); before that, an error.
func MarkSockets(pids []uint32, mark uint32) (int, error) {
	n := 0
	var errs []error
	for _, pid := range pids {
		m, err := markSocketsOf(pid, mark)
		n += m
		if err != nil {
			errs = append(errs, fmt.Errorf("pid %d: %w", pid, err))
		}
	}
	return n, errors.Join(errs...)
}

func markSocketsOf(pid uint32, mark uint32) (int, error) {
	dir := fmt.Sprintf("/proc/%d/fd", pid)
	ents, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil // gone: nothing of it is open any more
	}
	if err != nil {
		return 0, err
	}
	pfd, err := unix.PidfdOpen(int(pid), 0)
	if errors.Is(err, unix.ESRCH) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer unix.Close(pfd)
	n := 0
	var first error
	for _, e := range ents {
		link, err := os.Readlink(filepath.Join(dir, e.Name()))
		if err != nil || !strings.HasPrefix(link, "socket:[") {
			continue
		}
		target, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		fd, err := unix.PidfdGetfd(pfd, target, 0)
		if err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		dom, derr := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_DOMAIN)
		if derr == nil && (dom == unix.AF_INET || dom == unix.AF_INET6) {
			if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, int(mark)); err != nil {
				if first == nil {
					first = err
				}
			} else {
				n++
			}
		}
		unix.Close(fd)
	}
	return n, first
}
