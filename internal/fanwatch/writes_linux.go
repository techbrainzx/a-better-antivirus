package fanwatch

// Watching a few folders for what's written into them: the client mods'
// plugin folders (the plugin directory). A group of its own
// that reports names (FAN_REPORT_DFID_NAME, Linux 5.9): a file written and
// closed, made, or moved in, below a watched folder (and one level further
// down: a plugin can be a folder), with the process that did it.
//
// It only notices; nothing is held.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Write is a file written, made or moved in below a watched folder.
type Write struct {
	PID   uint32
	Image string // the program, read as the event came in ("" if gone)
	// PPID and Parent: what started it, read then too.
	PPID   uint32
	Parent string
	Path   string
	At     time.Time
}

// Writes watches what's written into a set of folders.
type Writes struct {
	// OnWrite is called for every write by a process other than this one,
	// in the goroutine that reads the events: it must not wait.
	OnWrite func(Write)
	Logf    func(format string, args ...any)

	group

	byDir  map[string]string // file handle -> folder
	marked map[string]bool
	tops   map[string]bool // the folders asked for (their sub-folders are marked too)
}

const writeMask = unix.FAN_CLOSE_WRITE | unix.FAN_MOVED_TO | unix.FAN_CREATE | unix.FAN_ONDIR | unix.FAN_EVENT_ON_CHILD

// NewWrites opens the fanotify group for writes. It needs root and Linux
// 5.9.
func NewWrites() (*Writes, error) {
	fd, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK|unix.FAN_REPORT_DFID_NAME, unix.O_RDONLY|unix.O_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("fanotify for writes (Linux 5.9 or later): %w", err)
	}
	w := &Writes{byDir: map[string]string{}, marked: map[string]bool{}, tops: map[string]bool{}}
	if err := w.group.init(fd); err != nil {
		return nil, err
	}
	return w, nil
}

// subdirs are the plain folders (never a link) right below dir.
func subdirs(dir string) []string {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() && e.Type()&os.ModeSymlink == 0 {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out
}

// Sync makes dirs the folders watched (with the folders right below them).
func (w *Writes) Sync(dirs []string) (errs []error) {
	want := map[string]bool{}
	tops := map[string]bool{}
	for _, d := range dirs {
		tops[d], want[d] = true, true
		for _, s := range subdirs(d) {
			want[s] = true
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.tops = tops
	for dir := range want {
		if err := w.markLocked(dir); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("watch folder %s: %w", dir, err))
		}
	}
	for dir := range w.marked {
		if !want[dir] {
			w.unmarkLocked(dir)
		}
	}
	return errs
}

func (w *Writes) markLocked(dir string) error {
	h, err := dirHandle(dir)
	if err != nil {
		return err
	}
	if w.byDir[h] == dir && w.marked[dir] {
		return nil
	}
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
		return os.ErrNotExist // gone, or a link: never followed
	}
	if err := unix.FanotifyMark(w.fd, unix.FAN_MARK_ADD|unix.FAN_MARK_DONT_FOLLOW|unix.FAN_MARK_ONLYDIR, writeMask, unix.AT_FDCWD, dir); err != nil {
		return err
	}
	w.byDir[h], w.marked[dir] = dir, true
	return nil
}

func (w *Writes) unmarkLocked(dir string) {
	unix.FanotifyMark(w.fd, unix.FAN_MARK_REMOVE|unix.FAN_MARK_DONT_FOLLOW|unix.FAN_MARK_ONLYDIR, writeMask, unix.AT_FDCWD, dir)
	delete(w.marked, dir)
	for h, x := range w.byDir {
		if x == dir {
			delete(w.byDir, h)
		}
	}
}

func (w *Writes) logf(format string, args ...any) {
	if w.Logf != nil {
		w.Logf(format, args...)
	}
}

// exeOf is the program process pid runs, "" if it's gone.
func exeOf(pid int32) string {
	p, err := os.Readlink("/proc/" + strconv.Itoa(int(pid)) + "/exe")
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(p, " (deleted)")
}

// ppidOf is the parent of process pid, 0 if it's gone.
func ppidOf(pid int32) uint32 {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(int(pid)) + "/stat")
	if err != nil {
		return 0
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')') // (the name may hold spaces and brackets)
	if i < 0 {
		return 0
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 2 {
		return 0
	}
	n, _ := strconv.ParseUint(f[1], 10, 32)
	return uint32(n)
}

// Run reads events until Close.
func (w *Writes) Run() {
	if !w.begin() {
		return
	}
	defer w.end()
	self := int32(os.Getpid())
	buf := make([]byte, 64<<10)
	fds := []unix.PollFd{{Fd: int32(w.fd), Events: unix.POLLIN}, {Fd: int32(w.wake[0]), Events: unix.POLLIN}}
	for {
		if _, err := unix.Poll(fds, -1); err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			w.logf("fanotify (writes): poll: %v", err)
			return
		}
		if fds[1].Revents != 0 {
			return
		}
		n, err := unix.Read(w.fd, buf)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			w.logf("fanotify (writes): read: %v", err)
			return
		}
		ne := binary.NativeEndian
		for off := 0; off+metaLen <= n; {
			evLen := int(ne.Uint32(buf[off:]))
			if evLen < metaLen || off+evLen > n {
				break
			}
			mask := ne.Uint64(buf[off+8:])
			pid := int32(ne.Uint32(buf[off+20:]))
			ev := buf[off : off+evLen]
			off += evLen
			if mask&unix.FAN_Q_OVERFLOW != 0 {
				w.logf("fanotify (writes): the kernel dropped events (queue overflow)")
				continue
			}
			if pid == self {
				continue
			}
			h, name, ok := dfidName(ev[metaLen:])
			if !ok || name == "." {
				continue
			}
			w.mu.Lock()
			dir := w.byDir[h]
			top := w.tops[dir]
			w.mu.Unlock()
			if dir == "" {
				continue
			}
			// A folder moved away keeps its mark: what happens in it now
			// happens elsewhere.
			if cur, err := dirHandle(dir); err != nil || cur != h {
				w.mu.Lock()
				if w.byDir[h] == dir {
					delete(w.byDir, h)
					delete(w.marked, dir)
				}
				w.mu.Unlock()
				continue
			}
			path := filepath.Join(dir, name)
			if top && mask&unix.FAN_ONDIR != 0 && mask&(unix.FAN_CREATE|unix.FAN_MOVED_TO) != 0 {
				// A folder plugin: what's written in it is watched too.
				w.mu.Lock()
				if !w.closed {
					w.markLocked(path)
				}
				w.mu.Unlock()
			}
			if w.OnWrite != nil {
				x := Write{PID: uint32(pid), Image: exeOf(pid), PPID: ppidOf(pid), Path: path, At: time.Now()}
				if x.PPID > 1 {
					x.Parent = exeOf(int32(x.PPID))
				}
				w.OnWrite(x)
			}
		}
	}
}
