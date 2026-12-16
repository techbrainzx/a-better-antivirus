package classify

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// kernelThreads are names the kernel's own threads go by: they have no
// program file, so a file named like one is a disguise wherever it is.
var kernelThreads = []string{"kworker", "kthreadd", "ksoftirqd", "kswapd", "migration", "rcu_", "jbd2", "khugepaged", "kcompactd",
	"kdevtmpfs", "kauditd", "oom_reaper", "watchdogd", "kblockd", "kintegrityd", "khungtaskd", "irq/"}

// posedUnix is the system program's name image carries outside the
// folders the system keeps its programs in ("" if it doesn't): a kernel
// thread's name anywhere, or the name of one of the daemons the system
// goes down with (see protected) outside the distribution's own folders
// and /usr/local (where people build such programs from source).
func posedUnix(image string) string {
	name := filepath.Base(image)
	for _, k := range kernelThreads {
		if strings.HasPrefix(name, k) {
			return name
		}
	}
	if !protected[name] || strings.HasPrefix(image, "/usr/local/") {
		return ""
	}
	for _, d := range systemDirs {
		if strings.HasPrefix(image, d) {
			return ""
		}
	}
	return name
}

// bornOf is when the file at path arrived: its birth time where the file
// system keeps one, else when its details last changed (which a program
// can't set back; zero if neither can be read).
func bornOf(path string) time.Time {
	var st unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, path, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_BTIME|unix.STATX_CTIME, &st); err != nil {
		return time.Time{}
	}
	if st.Mask&unix.STATX_BTIME != 0 && st.Btime.Sec != 0 {
		return time.Unix(st.Btime.Sec, int64(st.Btime.Nsec))
	}
	if st.Mask&unix.STATX_CTIME != 0 {
		return time.Unix(st.Ctime.Sec, int64(st.Ctime.Nsec))
	}
	return time.Time{}
}

// dirNames lists the programs in dir (regular files anyone may run; at
// most a few dozen looked at).
func dirNames(dir string) []string {
	f, err := os.Open(dir)
	if err != nil {
		return nil
	}
	defer f.Close()
	names, _ := f.Readdirnames(64)
	var out []string
	for _, n := range names {
		fi, err := os.Lstat(filepath.Join(dir, n))
		if err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			out = append(out, n)
		}
	}
	return out
}
