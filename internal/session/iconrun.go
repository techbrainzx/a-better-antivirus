package session

import "strings"

// How the icon (aba-app --tray) ends, for the service that started it.
const (
	// IconExitLeft: it went on purpose (hidden, switched off, ABA removed
	// or updated). Not started again.
	IconExitLeft = 0
	// IconExitThere: another icon runs for this person already. Tried again
	// a little later (the other may be on its way out).
	//
	// 117, a code nothing else ends with: not Go (0-2), not the C runtime's
	// abort() (3, or 0xC0000409 as a fail-fast), not an exception
	// (0xC0000005 and the like), not a signal (-1 for the service).
	// Icons before 2026-12-09 said 3, which an abort() says too: the
	// service now takes 3 as a crash and starts the icon again; were one
	// still running, the new icon sees it and says 117 (see
	// internal/service ended).
	IconExitThere = 117
	// IconExitThereOld is what icons before 2026-12-09 said for "there".
	IconExitThereOld = 3
)

// IconRun is ABA's icon as the service started it (LaunchIcon): the
// service starts one that died again (internal/service tray.go).
type IconRun struct {
	ended func() (bool, int)
	close func()
}

// Ended reports whether the icon has ended and, if so, its exit code (-1:
// ended by a signal, or not known).
func (r *IconRun) Ended() (bool, int) { return r.ended() }

// Close lets go of it (the icon goes on running).
func (r *IconRun) Close() {
	if r.close != nil {
		r.close()
	}
}

// isIconLine reports whether a command line is ABA's icon's (app --tray).
func isIconLine(cl string) bool {
	f := strings.Fields(cl)
	if len(f) < 2 {
		return false
	}
	for _, f := range f[1:] {
		if f == "--tray" {
			return true
		}
	}
	return false
}
