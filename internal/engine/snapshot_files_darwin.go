package engine

import (
	"os"
	"syscall"
	"time"
)

// born is when a file or folder was made (its birth time). A browser's copy
// (base::CopyFile: copyfile(COPYFILE_DATA)) is a new file, born when copied.
func born(fi os.FileInfo) time.Time {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return time.Unix(st.Birthtimespec.Sec, st.Birthtimespec.Nsec)
	}
	return time.Time{}
}

// procStart is a process's create time as procinfo.CreateTime gives it
// (microseconds since 1970) as a time.
func procStart(ct int64) time.Time {
	if ct <= 0 {
		return time.Time{}
	}
	return time.UnixMicro(ct)
}
