package classify

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// posedUnix is the macOS program's name image carries outside the folders
// macOS keeps its programs in ("" if it doesn't): one of the processes the
// desktop goes down with (see protected), or a name in Apple's own
// "com.apple." style.
func posedUnix(image string) string {
	if inSystem(image) {
		return ""
	}
	name := filepath.Base(image)
	if protected[name] || strings.HasPrefix(strings.ToLower(name), "com.apple.") {
		return name
	}
	return ""
}

// bornOf is when the file at path was made on this Mac (its birth time;
// zero if it can't be read).
func bornOf(path string) time.Time {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return time.Time{}
	}
	return time.Unix(st.Btim.Sec, st.Btim.Nsec)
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

var receipts struct {
	mu sync.Mutex
	m  map[string]string
}

// receiptOf names the installer package that put the file at path in
// place, as macOS's record of installed packages says ("" if none): an
// unsigned program an installer package put there was installed normally.
func receiptOf(path string) string {
	receipts.mu.Lock()
	if r, ok := receipts.m[path]; ok {
		receipts.mu.Unlock()
		return r
	}
	receipts.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "/usr/sbin/pkgutil", "--file-info", path).Output()
	r := ""
	for _, line := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "pkgid:"); ok {
			r = strings.TrimSpace(v)
			break
		}
	}
	receipts.mu.Lock()
	if receipts.m == nil || len(receipts.m) > 512 {
		receipts.m = map[string]string{}
	}
	receipts.m[path] = r
	receipts.mu.Unlock()
	return r
}
