package procinfo

// ABA never freezes itself.
//
// The engine already leaves ABA's own programs alone (IsSelf: same file as
// the service), but that is a decision made higher up, by file. The calls
// that actually stop a process or a thread now refuse, on their own, ABA's
// service process (this process) and the helpers it started and named here
// (Protect): the stall watch (see package service, stallwatch.go) is one.
// A freeze that reached one of them by a reused process or thread number
// (a caught program's thread that ended, its number given to a new thread
// of the service) would stop ABA itself: on Windows a service thread
// suspended while it runs Go code keeps the Go runtime from ever stopping
// the world, so the whole service stops at its next garbage collection
// (docs/test-runs/2026-12-10-stall.md).

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// ErrProtected: the process is ABA's own (see Protected); it is never frozen.
var ErrProtected = errors.New("it's ABA's own process")

var (
	protectMu sync.Mutex
	protected = map[uint32]bool{}
)

// Protect marks pid, a helper this process started, as never to be frozen
// (until Unprotect: call that once the helper has ended, its number may be
// someone else's after).
func Protect(pid uint32) {
	protectMu.Lock()
	protected[pid] = true
	protectMu.Unlock()
}

// Unprotect undoes Protect.
func Unprotect(pid uint32) {
	protectMu.Lock()
	delete(protected, pid)
	protectMu.Unlock()
}

// Protected reports whether pid is this process or a helper marked with
// Protect. In tests, the installed ABA's own programs too (testsKeepOff).
func Protected(pid uint32) bool {
	if pid == uint32(os.Getpid()) {
		return true
	}
	protectMu.Lock()
	p := protected[pid]
	protectMu.Unlock()
	return p || testsKeepOff(pid)
}

// testsKeepOff: in tests (only), the installed ABA's programs (its service,
// CLI and app) are never frozen, held or ended, whatever a test asks. A
// test program runs as administrator on test PCs where ABA is installed and
// running; nothing it does may reach that install.
func testsKeepOff(pid uint32) bool {
	if !testing.Testing() {
		return false
	}
	img, err := ImagePath(pid)
	if err != nil || img == "" {
		return false
	}
	for _, p := range paths.InstalledPrograms() {
		if sameProgram(img, p) {
			return true
		}
	}
	return false
}

func sameProgram(a, b string) bool {
	a, b = filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}
