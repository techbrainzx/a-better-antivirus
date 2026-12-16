//go:build !windows

package plainerr

import "syscall"

const (
	errnoNoSpace     = syscall.ENOSPC
	errnoAddrInUse   = syscall.EADDRINUSE
	errnoNetUnreach  = syscall.ENETUNREACH
	errnoHostUnreach = syscall.EHOSTUNREACH
)

func isWindowsDiskFull(uintptr) bool { return false }
