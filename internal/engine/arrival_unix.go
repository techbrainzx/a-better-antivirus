//go:build !windows

package engine

import (
	"os"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vulnix0x4/a-better-antivirus/internal/origin"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
)

// looker reads by name (there's no safefile here yet): never through a
// link, never a bait, never waiting on a pipe; bounded by the caller.
type looker struct {
	baits map[string]string
	until time.Time
}

func newLooker(e *Engine, baits map[string]string, _ func(string, safefile.Options, time.Duration) (safefile.Facts, bool), until time.Time) *looker {
	return &looker{baits: baits, until: until}
}

// plain: a plain file (no link, no pipe), not a bait.
func (l *looker) plain(p string) (os.FileInfo, bool) {
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() && !fi.IsDir() {
		return nil, false
	}
	if id, ok := paths.FileID(p); ok && l.baits[id] != "" {
		return nil, false
	}
	return fi, true
}

func (l *looker) Mark(p string) (*origin.Origin, int) {
	if _, ok := l.plain(p); !ok || time.Until(l.until) <= 0 {
		return nil, -1
	}
	return origin.Of(p), -1
}

func (l *looker) Born(p string) time.Time { return origin.Born(p) }

func (l *looker) Size(p string) int64 {
	if fi, ok := l.plain(p); ok && fi.Mode().IsRegular() {
		return fi.Size()
	}
	return -1
}

func (l *looker) Names(dir string) []string {
	if fi, ok := l.plain(dir); !ok || !fi.IsDir() || time.Until(l.until) <= 0 {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return nil
	}
	defer d.Close()
	names, _ := d.Readdirnames(maxNames)
	return names
}

func (l *looker) Lists(zip, name string, size int64) bool {
	if fi, ok := l.plain(zip); !ok || !fi.Mode().IsRegular() || time.Until(l.until) <= 0 {
		return false
	}
	fd, err := unix.Open(zip, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	f := os.NewFile(uintptr(fd), zip)
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	return origin.ZipLists(f, fi.Size(), name, size)
}
