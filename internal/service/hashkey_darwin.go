package service

import (
	"os"
	"strconv"
	"syscall"
)

// changeStamp is when fi's file last changed in any way (its status change
// time): unlike its modified time, no program can set it back, so an edit
// that puts the old size and time back is still a new file to the hash
// cache (a script pinned to its fingerprint: classify/scriptpin.go).
func changeStamp(fi os.FileInfo) string {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return strconv.FormatInt(st.Ctimespec.Nano(), 10)
	}
	return ""
}
