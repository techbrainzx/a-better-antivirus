package engine

import (
	"os"
	"syscall"
	"time"
)

// fileBorn is when the file at path was made on this disk (its creation
// time; zero if it can't be read): copying, unpacking or downloading a
// file makes it anew. For classify's Born.
func fileBorn(path string) time.Time {
	fi, err := os.Stat(path)
	if err != nil {
		return time.Time{}
	}
	if d, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok {
		return time.Unix(0, d.CreationTime.Nanoseconds())
	}
	return time.Time{}
}
