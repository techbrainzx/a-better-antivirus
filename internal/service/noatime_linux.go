package service

import (
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

func birthOf(path string, _ *unix.Stat_t) time.Time {
	var sx unix.Statx_t
	if unix.Statx(unix.AT_FDCWD, path, 0, unix.STATX_BTIME, &sx) != nil || sx.Mask&unix.STATX_BTIME == 0 {
		return time.Time{}
	}
	return time.Unix(sx.Btime.Sec, int64(sx.Btime.Nsec))
}

// recordsNoReads: path's disk is mounted not to keep last-read times
// (noatime; ZFS's atime=off shows the same way).
func recordsNoReads(path string) bool {
	var fs unix.Statfs_t
	return unix.Statfs(filepath.Dir(path), &fs) == nil && fs.Flags&unix.ST_NOATIME != 0
}
