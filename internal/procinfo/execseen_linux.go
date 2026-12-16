package procinfo

// What a process was when it started running its program, from ABA's own
// record of process starts, against what it shows now.
//
// A process can change some of what /proc shows of it after it starts: the
// words of its command line (they are its own memory), its working folder,
// and, where it may use a user namespace of its own, which file /proc names
// as its program. So for whatever makes ABA lenient, ABA goes by what its
// record saw when the program started; what a process shows later is only
// evidence.

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// LookExec is what process pid runs now, read for the start record the
// moment its start is reported (withArgs: its command line too). Image is
// "" once it has ended.
func LookExec(pid uint32, withArgs bool) Exec {
	var e Exec
	link := fmt.Sprintf("/proc/%d/exe", pid)
	p, err := os.Readlink(link)
	if err != nil {
		return e
	}
	var st, at unix.Stat_t
	if unix.Stat(link, &st) == nil {
		e.Dev, e.Ino = st.Dev, st.Ino
	}
	e.Image = strings.TrimSuffix(p, " (deleted)")
	e.AtName = e.Ino != 0 && e.Image == p && unix.Stat(p, &at) == nil && at.Dev == st.Dev && at.Ino == st.Ino
	e.Cwd, _ = os.Readlink(fmt.Sprintf("/proc/%d/cwd", pid))
	if withArgs {
		if a, err := Args(pid); err == nil {
			e.Args, e.HasArgs = a, true
		}
	}
	return e
}

var execRecord atomic.Pointer[func(pid uint32, createTime int64) (Exec, bool)]

// SetExecRecord hands procinfo what ABA's record of process starts saw of
// the process pid that started at createTime (see Exec): ok false where it
// saw nothing (started before the record began, a report the kernel
// dropped, a system without the reports). The service calls it once its
// record runs.
func SetExecRecord(f func(pid uint32, createTime int64) (Exec, bool)) {
	execRecord.Store(&f)
}

// RecordedExec is what ABA's record saw of the running process pid as it
// started (see SetExecRecord).
func RecordedExec(pid uint32) (Exec, bool) {
	f := execRecord.Load()
	if f == nil || *f == nil {
		return Exec{}, false
	}
	ct, err := CreateTime(pid)
	if err != nil {
		return Exec{}, false
	}
	return (*f)(pid, ct)
}

// RecordedExecAt is what ABA's record saw of process pid, the one that
// started at createTime, as it started: for one that has ended too.
func RecordedExecAt(pid uint32, createTime int64) (Exec, bool) {
	f := execRecord.Load()
	if f == nil || *f == nil {
		return Exec{}, false
	}
	return (*f)(pid, createTime)
}

// ArgsWhole reports whether process pid's command line, as it shows it
// now, fills exactly the space the kernel gave its arguments when it
// started its program (/proc/<pid>/stat's arg_start and arg_end): every
// argument there, none blank, nothing spilling past it. A program that
// wrote a shorter command line over its own leaves blanks; a longer one
// runs past the end. What it can't show: one written over with another of
// exactly the same length (see classify's start_linux.go, where that
// matters only for a script pinned by its content).
func ArgsWhole(pid uint32) bool {
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	i := strings.LastIndexByte(string(stat), ')')
	if i < 0 {
		return false
	}
	f := strings.Fields(string(stat[i+1:]))
	// (Fields 48 and 49 of the whole line; the first after ")" is 3.)
	if len(f) < 47 {
		return false
	}
	start, err1 := strconv.ParseUint(f[45], 10, 64)
	end, err2 := strconv.ParseUint(f[46], 10, 64)
	if err1 != nil || err2 != nil || end <= start {
		return false
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return false
	}
	return argsFill(raw, end-start)
}

// argsFill: raw, a command line as /proc gives it, is size bytes, each
// argument ended by one NUL, none empty.
func argsFill(raw []byte, size uint64) bool {
	return uint64(len(raw)) == size && len(raw) > 0 && raw[0] != 0 && raw[len(raw)-1] == 0 && !strings.Contains(string(raw), "\x00\x00")
}

// ExeChanged says why the file /proc names as process pid's program is not
// the one it started running ("" when nothing says so): it differs from the
// one ABA's record saw at its start, or the process runs none of that file's
// code (its own code then came from elsewhere). Either way the name is no
// longer the program's, and nothing vouches for it.
func ExeChanged(pid uint32) string {
	link := fmt.Sprintf("/proc/%d/exe", pid)
	var st unix.Stat_t
	if unix.Stat(link, &st) != nil {
		return ""
	}
	if p, _ := os.Readlink(link); strings.HasPrefix(p, "/memfd:") {
		return "" // (run from memory: judged as that)
	}
	if e, ok := RecordedExec(pid); ok && e.Ino != 0 && (e.Dev != st.Dev || e.Ino != st.Ino) {
		return "the program it shows (" + strings.TrimSuffix(readlink(link), " (deleted)") + ") isn't the one it was started as (" + e.Image + ")"
	}
	if !mapsFile(pid, st.Dev, st.Ino) {
		return "none of the code it runs comes from the program it shows (" + strings.TrimSuffix(readlink(link), " (deleted)") + ")"
	}
	return ""
}

func readlink(p string) string {
	s, _ := os.Readlink(p)
	return s
}

// mapsFile: process pid has the file dev/ino loaded. Each loaded file is
// compared through the kernel's own handle on that mapping
// (/proc/PID/map_files, as mapped() does), never by the numbers the maps
// text prints: those name the file system's own device, which on btrfs is
// never the device stat reports for a file (each subvolume has its own),
// and on overlay file systems of older kernels they name the layer below.
// Where the handles can't be read (ABA without the rights for them) this
// check says nothing: true, never "changed".
func mapsFile(pid uint32, dev, ino uint64) bool {
	return mapsFileIn(fmt.Sprintf("/proc/%d", pid), dev, ino)
}

func mapsFileIn(proc string, dev, ino uint64) bool {
	f, err := os.Open(proc + "/maps")
	if err != nil {
		return true // (can't tell: no sign)
	}
	defer f.Close()
	wantIno := strconv.FormatUint(ino, 10)
	var first, rest []string // one range per loaded file: same inode number first
	files := map[string]bool{}
	any := false
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		if len(fl) < 5 {
			continue
		}
		any = true
		if len(fl) < 6 || fl[4] == "0" || !strings.HasPrefix(fl[5], "/") {
			continue // (memory of its own, [heap], [vdso]...)
		}
		if key := fl[3] + " " + fl[4] + " " + fl[5]; files[key] {
			continue
		} else {
			files[key] = true
		}
		if fl[4] == wantIno {
			first = append(first, fl[0])
		} else {
			rest = append(rest, fl[0])
		}
	}
	if !any {
		return true // (no maps at all: a kernel thread, or it's ending)
	}
	for _, rng := range append(first, rest...) {
		var st unix.Stat_t
		if err := unix.Stat(proc+"/map_files/"+rng, &st); err != nil {
			if err == unix.ENOENT {
				continue // (unmapped meanwhile)
			}
			return true // (no rights to the handles: no verdict)
		}
		if st.Dev == dev && st.Ino == ino {
			return true
		}
	}
	return false
}

// startedAtName: ABA saw the running file at name, in ABA's own view of the
// disk, when the process started (its record, Exec.AtName) or, for a
// process it had no on-time look at, when it first could look (NoteAtName:
// running before ABA's service started, or read late). Otherwise nothing
// says so.
func startedAtName(pid uint32, name string, running *unix.Stat_t) bool {
	if e, ok := RecordedExec(pid); ok && e.AtName && e.Image == name && e.Dev == running.Dev && e.Ino == running.Ino {
		return true
	}
	return notedAtName(pid, name, running)
}
