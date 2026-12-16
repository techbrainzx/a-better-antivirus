//go:build !windows

package service

import (
	"time"

	"golang.org/x/sys/unix"
)

// fileTimes is a file's last-read and last-change times.
func fileTimes(path string) (atime, mtime time.Time, err error) {
	st, err := fileStamps(path)
	return st.atime, st.mtime, err
}

// fileStamps is a file's times as any program can see them (birth: zero
// where the system doesn't keep it).
func fileStamps(path string) (fileStamp, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return fileStamp{}, err
	}
	return fileStamp{atime: time.Unix(st.Atim.Unix()), mtime: time.Unix(st.Mtim.Unix()), ctime: time.Unix(st.Ctim.Unix()),
		birth: birthOf(path, &st), links: uint64(st.Nlink)}, nil
}
