//go:build !windows

package engine

import (
	"fmt"
	"os"
	"syscall"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
)

// dirBorn is when the plain folder at path (not a link) was made.
func dirBorn(path string) (time.Time, bool) {
	fi, err := os.Lstat(path)
	if err != nil || !baits.PlainDir(fi) {
		return time.Time{}, false
	}
	return born(fi), true
}

// fileFacts looks at path itself (never through a link at its end). Not ok
// for anything but a plain file.
func fileFacts(path string) (fileInfo, bool) {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return fileInfo{}, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileInfo{}, false
	}
	return fileInfo{size: fi.Size(), mtime: fi.ModTime(), born: born(fi), id: fmt.Sprintf("%x:%x", uint64(st.Dev), uint64(st.Ino))}, true
}
