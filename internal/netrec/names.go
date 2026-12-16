package netrec

import (
	"sync/atomic"
	"time"
)

// Names: every name a program asks the system to look up, answered or not,
// that a watcher wants to hear of (the honey hosts: see the engine's
// honey.go). A made-up name never resolves, so the record's own list of
// names (only those that gave addresses) never has it. Windows only: the
// DNS Client's events name the program.

type nameWatch struct {
	match func(string) bool
	fn    func(at time.Time, pid uint32, name string)
}

var nameFn atomic.Pointer[nameWatch]

// SetOnName has fn told of each lookup of a name match accepts. Both are
// called in the record's own callback: they must be quick. nil: nothing.
func SetOnName(match func(string) bool, fn func(at time.Time, pid uint32, name string)) {
	if match == nil || fn == nil {
		nameFn.Store(nil)
		return
	}
	nameFn.Store(&nameWatch{match, fn})
}

func tellName(at time.Time, pid uint32, name string) {
	if w := nameFn.Load(); w != nil && pid != 0 && name != "" && w.match(name) {
		w.fn(at, pid, name)
	}
}
