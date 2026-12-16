package procinfo

import "errors"

// ErrNotSame: the process with that number isn't the one asked about any
// more (it ended, and its number went to another process, or it runs
// another program now). KillExact leaves it alone.
var ErrNotSame = errors.New("that process number belongs to another process now")

// ErrCritical: the process is one the system can't do without (ending it
// stops the computer). KillExact never ends one.
var ErrCritical = errors.New("it's a process the system can't do without")

// SameProgramAsParent reports whether process self was started by a process
// (parent) running the very same program file, as imageNow (the kernel's
// name for a process's file now) tells. A parent of 1 or less (launchd,
// init: the real parent is gone) never is.
func SameProgramAsParent(self, parent uint32, imageNow func(pid uint32) (string, bool)) bool {
	if parent <= 1 || parent == self {
		return false
	}
	s, ok := imageNow(self)
	if !ok || s == "" {
		return false
	}
	p, ok := imageNow(parent)
	return ok && p == s
}
