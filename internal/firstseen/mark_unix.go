//go:build darwin || linux

package firstseen

import (
	"strconv"

	"golang.org/x/sys/unix"
)

// Mark is the plain file at path's identity (device and inode), size and
// when its details last changed (which no program can set; a link isn't
// followed). false: it can't be read, or isn't a plain file.
func Mark(path string) (string, bool) {
	var st unix.Stat_t
	if unix.Lstat(path, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return "", false
	}
	return strconv.FormatUint(uint64(st.Dev), 10) + ":" + strconv.FormatUint(st.Ino, 10) + ":" + strconv.FormatInt(st.Size, 10) + ":" +
		strconv.FormatInt(int64(st.Ctim.Sec), 10) + "." + strconv.FormatInt(int64(st.Ctim.Nsec), 10), true
}
