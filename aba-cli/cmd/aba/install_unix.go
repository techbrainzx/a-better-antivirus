//go:build linux || darwin

package main

import (
	"os"
	"runtime"
	"syscall"
)

func installedPath() (string, error) {
	if runtime.GOOS == "darwin" {
		return "/Library/Application Support/File Access Monitor/File Access Monitor.app/Contents/MacOS/famsvc", nil
	}
	return "/usr/local/lib/file-access-monitor/aba", nil
}

func trusted(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	mode := info.Mode()
	return ok && stat.Uid == 0 && mode.Perm()&0022 == 0 &&
		(info.IsDir() || mode&(os.ModeSetuid|os.ModeSetgid) == 0 && mode.Perm()&0111 != 0)
}

func start(path string, args []string) (int, error) {
	// Replacing the client keeps terminal input, job control and signals intact.
	return 0, syscall.Exec(path, append([]string{path}, args...), os.Environ())
}
