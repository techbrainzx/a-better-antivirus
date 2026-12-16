//go:build !windows

package procinfo

// Exited is Windows' (a process kept after it exited because a program
// holds it open); elsewhere a process that exited is gone or a zombie the
// usual checks already see: false.
func Exited(pid uint32) bool { return false }
