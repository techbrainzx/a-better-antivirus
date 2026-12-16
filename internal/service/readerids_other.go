//go:build !linux

package service

// readerQuit: Windows' and macOS's start times tell two processes with the
// same number apart (to 100 ns, to the microsecond): no hold is needed.
func readerQuit(uint32, int64) bool { return false }
