package engine

// ABA itself (V03, round 3; docs/typed-and-budget.md "ABA's own program"):
// the running service process (SelfPID) and the programs it starts and
// registers here (RegisterOwn: by process number and start time, in
// memory only), such as the verified new version it hands an update to.
// Never a file: a copy of ABA's program, byte for byte, anywhere, is judged
// like any program (a same-user program can start one suspended and put
// its own code in it). Nothing else gets ABA's pass.
//
// (Ops.IsSelf, "same file as ABA", stays only where ABA would otherwise
// blocklist or quarantine its own file, which would stop ABA itself, and
// for the words of a log line; it never lets a process go.)

import (
	"os"
	"strings"
	"sync"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

type ownKey struct {
	pid uint32
	ct  int64
}

// ownBook is what the service registered.
type ownBook struct {
	mu    sync.Mutex
	procs map[ownKey]bool
}

// RegisterOwn records that the service started pid (which started at ct,
// the system's own start time for it): ABA's own from now on, for as long
// as that process runs. The service calls it right after starting the
// program, before it can have done anything worth judging (a program it
// starts runs ABA's own verified file: the new version of an update, ABA's
// stall watch, its restart).
func (e *Engine) RegisterOwn(pid uint32, ct int64) {
	if pid == 0 || ct == 0 {
		return
	}
	e.own.mu.Lock()
	defer e.own.mu.Unlock()
	if e.own.procs == nil {
		e.own.procs = map[ownKey]bool{}
	}
	if len(e.own.procs) > 64 { // (a handful at a time: forget the oldest-looking lot)
		e.own.procs = map[ownKey]bool{}
	}
	e.own.procs[ownKey{pid, ct}] = true
}

// Own reports whether the running process pid is ABA itself (own.go).
func (e *Engine) Own(pid uint32) bool { return e.ownPID(pid) }

// OwnAt reports whether pid, which started at ct, is ABA itself.
func (e *Engine) OwnAt(pid uint32, ct int64) bool { return e.isOwn(pid, ct) }

// isOwn reports whether pid, which started at ct, is ABA itself: the
// service, a program the service registered, or the WebView2 that the
// registered app shows its screens in, or the installed app opened through
// UAC and its WebView2 (ownwebview.go).
func (e *Engine) isOwn(pid uint32, ct int64) bool {
	if pid == 0 {
		return false
	}
	if pid == e.SelfPID {
		return true
	}
	if e.isRegistered(pid, ct) {
		return true
	}
	if _, uac := e.Ops.(uacElevation); !uac && !e.anyOwnRegistered() {
		return false // (nothing to anchor on: no more to look up)
	}
	if ct == 0 || e.Ops.CreateTime(pid) != ct {
		return false
	}
	image, err := e.Ops.ImagePath(pid)
	if err != nil {
		return false
	}
	switch strings.ToLower(baseName(image)) {
	case webViewExe:
		return e.ownWebView(pid, ct)
	case strings.ToLower(baseName(paths.InstalledApp())):
		return e.uacApp(pid, ct, image)
	}
	return false
}

// ownPID is isOwn for a running process (its start time asked now).
func (e *Engine) ownPID(pid uint32) bool {
	if pid == e.SelfPID && pid != 0 {
		return true
	}
	return e.isOwn(pid, e.Ops.CreateTime(pid))
}

// selfFile reports whether image is the very file the running ABA runs
// (its path, not only its content): the one file ABA must never cut off
// from the network, put on the blocklist or blame. A copy of ABA's
// program elsewhere, byte for byte, is judged like any file (re-check 4:
// a copy kept off the network cut by its content alone).
func (e *Engine) selfFile(image string) bool {
	if image == "" || !e.Ops.IsSelf(image) {
		return false
	}
	self := selfExe()
	return self != "" && (paths.Same(image, self) || paths.Same(realPath(image), realPath(self)))
}

// selfExe is the running ABA's own program (a variable for the tests).
var selfExe = func() string {
	p, err := os.Executable()
	if err != nil {
		return ""
	}
	return p
}
