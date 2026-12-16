package notify

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"syscall"
)

// The programs `aba notify` starts on macOS (osascript's dialog, ABA.app's
// notifier) wait for the person. When the service closes the popup (its
// alert was answered, a newer one replaced it, the service stops), they
// must go with it: before, `aba notify` ended on SIGTERM and left its
// osascript dialog on the screen, an orphan nobody would close.
var kids struct {
	sync.Mutex
	on       bool
	stopping bool // told to stop: nothing new is started
	set      map[*os.Process]bool
}

// EndChildrenOnSignal makes this process end what it started, then itself,
// when it's told to stop (SIGTERM, SIGINT, SIGHUP). Only for `aba notify`:
// never in the service, which stops in its own way.
func EndChildrenOnSignal() {
	kids.Lock()
	defer kids.Unlock()
	if kids.on {
		return
	}
	kids.on = true
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	go func() {
		sig := <-ch
		// (Under the lock: a child being started right now is on the list
		// before this looks, or is never started.)
		kids.Lock()
		kids.stopping = true
		for p := range kids.set {
			p.Signal(syscall.SIGTERM)
		}
		kids.Unlock()
		code := 1
		if s, ok := sig.(syscall.Signal); ok {
			code = 128 + int(s)
		}
		os.Exit(code)
	}()
}

// startKid starts cmd and keeps it on the list EndChildrenOnSignal ends;
// done takes it off again.
func startKid(cmd *exec.Cmd) (done func(), err error) {
	kids.Lock()
	if kids.stopping {
		kids.Unlock()
		return func() {}, errStopping
	}
	if err := cmd.Start(); err != nil {
		kids.Unlock()
		return func() {}, err
	}
	p := cmd.Process
	if kids.set == nil {
		kids.set = map[*os.Process]bool{}
	}
	kids.set[p] = true
	kids.Unlock()
	return func() {
		kids.Lock()
		delete(kids.set, p)
		kids.Unlock()
	}, nil
}

var errStopping = errors.New("stopping")
