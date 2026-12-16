package plainerr

import "syscall"

// (Go's syscall names a few POSIX codes on Windows too: never returned by
// Windows itself, but kept so the shared code reads the same.)
const (
	errnoNoSpace     = syscall.ENOSPC
	errnoAddrInUse   = syscall.Errno(10048)
	errnoNetUnreach  = syscall.Errno(10051)
	errnoHostUnreach = syscall.Errno(10065)
)

func isWindowsDiskFull(code uintptr) bool { return code == 112 || code == 39 }
