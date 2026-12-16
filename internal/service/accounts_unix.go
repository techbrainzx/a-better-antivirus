//go:build !windows

package service

import (
	"os"
	"runtime"
	"sync/atomic"
	"syscall"
)

var lastAccountSession atomic.Int64

// Called from the existing minute beat. A login changes the console owner
// on macOS or the contents of /run/user on Linux.
func accountSessionChanged() bool {
	file := "/run/user"
	if runtime.GOOS == "darwin" {
		file = "/dev/console"
	}
	fi, err := os.Stat(file)
	if err != nil {
		return false
	}
	marker := fi.ModTime().UnixNano()
	if runtime.GOOS == "darwin" {
		marker = int64(fi.Sys().(*syscall.Stat_t).Uid)
	}
	return lastAccountSession.Swap(marker) != marker
}
