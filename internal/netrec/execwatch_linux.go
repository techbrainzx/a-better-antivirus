package netrec

// Which program file each process starts running, heard from the file's
// side: a fanotify group told of every exec open (FAN_OPEN_EXEC, Linux 5.0)
// on every filesystem programs can be run from. Each report holds the file
// itself, so a program that ended within a millisecond (a starter that ran
// `sh -c "… cat your-passwords"` and quit before its exec report was read)
// is still named by its file (Record.ExecFile). Only a notification: it
// never holds anything up.

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// WatchExecFiles tells r which program file each process starts running
// until ctx ends. Filesystems mounted later (a USB stick) are added within
// remarkEvery.
func WatchExecFiles(ctx context.Context, r *Record, logf func(string, ...any)) error {
	fd, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK,
		unix.O_RDONLY|unix.O_CLOEXEC|unix.O_LARGEFILE|unix.O_NOATIME)
	if err != nil {
		return fmt.Errorf("fanotify: %w", err)
	}
	defer unix.Close(fd)
	marked, ours := map[uint64]bool{}, map[int]bool{}
	n, err := markExecFilesystems(fd, marked, ours)
	if n == 0 {
		if err == nil {
			err = errors.New("no filesystem to watch")
		}
		return err
	}
	logf("start record: hearing which file each program runs, on %d filesystem(s) (fanotify)", n)

	self := int32(os.Getpid())
	buf := make([]byte, 64<<10)
	const metaLen = 24
	remarked := time.Now()
	lostLogged := time.Time{}
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for ctx.Err() == nil {
		if time.Since(remarked) > remarkEvery {
			remarked = time.Now()
			markExecFilesystems(fd, marked, ours)
		}
		if _, err := unix.Poll(fds, 1000); err != nil && !errors.Is(err, unix.EINTR) {
			return fmt.Errorf("fanotify (exec files): poll: %w", err)
		}
		n, err := unix.Read(fd, buf)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			return fmt.Errorf("fanotify (exec files): read: %w", err)
		}
		at := sinceBoot()
		ne := binary.NativeEndian
		for off := 0; off+metaLen <= n; {
			evLen := int(ne.Uint32(buf[off:]))
			if evLen < metaLen || off+evLen > n {
				break
			}
			mask := ne.Uint64(buf[off+8:])
			efd := int32(ne.Uint32(buf[off+16:]))
			pid := int32(ne.Uint32(buf[off+20:]))
			off += evLen
			if mask&unix.FAN_Q_OVERFLOW != 0 && time.Since(lostLogged) > time.Minute {
				lostLogged = time.Now()
				logf("start record: the system dropped some reports of which file a program runs (too many at once)")
			}
			if efd < 0 {
				continue
			}
			if pid > 0 && pid != self {
				p := hostPathOf(int(efd), ours)
				if p == "" && time.Since(remarked) > time.Second {
					// (A mount made since the last look: a USB stick.)
					remarked = time.Now()
					markExecFilesystems(fd, marked, ours)
					p = hostPathOf(int(efd), ours)
				}
				if p != "" {
					// (its first bytes, through the file the report holds:
					// a script's #!, see ranFile)
					var head [2]byte
					n, _ := unix.Pread(int(efd), head[:], 0)
					r.ExecFileOf(uint32(pid), at, p, n > 0 && IsScript(head[:n]))
				}
			}
			unix.Close(int(efd))
		}
	}
	return ctx.Err()
}

// remarkEvery is how often the filesystems are looked over again for new
// ones.
const remarkEvery = 30 * time.Second

// hostPathOf is the path, as ABA sees the files, of the file an exec
// report's descriptor is open on (a deleted file by the name it had): ""
// when the file was reached through a mount that isn't one of ABA's own
// (ours, by mount ID): a program run inside its own sandbox or container,
// reported by the name it sees there (/app/bin/…), which here is
// something else, or nothing. Never a wrong name.
func hostPathOf(fd int, ours map[int]bool) string {
	id := mountIDOf(fd)
	if id < 0 || !ours[id] {
		return ""
	}
	p, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
	if err != nil || !strings.HasPrefix(p, "/") {
		return ""
	}
	return strings.TrimSuffix(p, " (deleted)")
}

// mountIDOf is the ID of the mount the descriptor fd was opened through
// (-1 if unknown).
func mountIDOf(fd int) int {
	b, err := os.ReadFile("/proc/self/fdinfo/" + strconv.Itoa(fd))
	if err != nil {
		return -1
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "mnt_id:"); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				return n
			}
		}
	}
	return -1
}

// markExecFilesystems marks every filesystem programs can be run from that
// isn't marked yet (by its device number): n is how many are marked in all.
// ours gets the ID of every mount ABA sees (see hostPathOf).
func markExecFilesystems(fd int, marked map[uint64]bool, ours map[int]bool) (n int, err error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return len(marked), err
	}
	defer f.Close()
	var last error
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if f := strings.Fields(sc.Text()); len(f) > 0 {
			if id, err := strconv.Atoi(f[0]); err == nil {
				ours[id] = true
			}
		}
		dir, ok := execMount(sc.Text())
		if !ok {
			continue
		}
		var st unix.Stat_t
		if unix.Stat(dir, &st) != nil || marked[uint64(st.Dev)] {
			continue
		}
		if e := unix.FanotifyMark(fd, unix.FAN_MARK_ADD|unix.FAN_MARK_FILESYSTEM, unix.FAN_OPEN_EXEC, unix.AT_FDCWD, dir); e != nil {
			last = fmt.Errorf("%s: %w", dir, e)
			continue
		}
		marked[uint64(st.Dev)] = true
	}
	return len(marked), last
}

// execMount is the mount point of one line of /proc/self/mountinfo, when
// programs can be run from it: a real filesystem (or tmpfs: /tmp, /dev/shm)
// not mounted noexec.
func execMount(line string) (dir string, ok bool) {
	pre, post, found := strings.Cut(line, " - ")
	if !found {
		return "", false
	}
	f, g := strings.Fields(pre), strings.Fields(post)
	if len(f) < 6 || len(g) < 1 {
		return "", false
	}
	for _, o := range strings.Split(f[5], ",") {
		if o == "noexec" {
			return "", false
		}
	}
	if noExecFS[g[0]] {
		return "", false
	}
	return unescapeMount(f[4]), true
}

// noExecFS are the kinds of filesystem nothing is run from.
var noExecFS = map[string]bool{
	"proc": true, "sysfs": true, "cgroup": true, "cgroup2": true, "bpf": true, "tracefs": true, "debugfs": true,
	"devpts": true, "mqueue": true, "hugetlbfs": true, "pstore": true, "securityfs": true, "configfs": true,
	"fusectl": true, "efivarfs": true, "autofs": true, "binfmt_misc": true, "nsfs": true, "rpc_pipefs": true,
	"selinuxfs": true, "devtmpfs": true,
}

// unescapeMount undoes mountinfo's octal escapes (\040 is a space).
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
