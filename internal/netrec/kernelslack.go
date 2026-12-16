package netrec

import "time"

// kernelCmdSlack (declared in kernelcmd.go, the command lines' allowance) is
// how far before a start report's (or a process query's) time the kernel's
// own start of that process may be: the two read the clock apart, by a few
// milliseconds. The same 20 ms serves both.

// startedFrom: the kernel's start at at may be the start of a process
// created at created (from a moment before then on).
func startedFrom(at, created time.Time) bool {
	return !at.Before(created.Add(-kernelCmdSlack))
}
