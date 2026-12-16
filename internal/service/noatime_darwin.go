package service

import (
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

func birthOf(_ string, st *unix.Stat_t) time.Time { return time.Unix(st.Btim.Unix()) }

// recordsNoReads: path's disk is mounted not to keep last-read times.
func recordsNoReads(path string) bool {
	var fs unix.Statfs_t
	return unix.Statfs(filepath.Dir(path), &fs) == nil && fs.Flags&unix.MNT_NOATIME != 0
}
