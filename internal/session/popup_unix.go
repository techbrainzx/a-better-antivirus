//go:build darwin || linux

package session

import (
	"os/exec"
	"sync"
	"syscall"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// Popup is a program the service started in someone's session that stays
// until the person answers it: the `aba notify` popup. The service keeps it
// so it can close the ones nobody needs any more (see service/popups.go).
type Popup struct {
	session uint32
	mu      sync.Mutex
	alive   func() bool // still up
	end     func()      // ends it
	ended   bool
}

// watchPopup is the Popup of cmd, started as its own process group (Setsid):
// End ends the whole group and everything started from it (endTree).
func watchPopup(session uint32, cmd *exec.Cmd) *Popup {
	done := make(chan struct{})
	go func() {
		cmd.Wait()
		close(done)
	}()
	pid := cmd.Process.Pid
	return &Popup{session: session,
		alive: func() bool {
			select {
			case <-done:
				return false
			default:
				return true
			}
		},
		end: func() { endTree(pid) },
	}
}

// Session is the session it shows in (on macOS and Linux: the person's uid).
func (p *Popup) Session() uint32 { return p.session }

// Running reports whether it's still up (not answered, not closed).
func (p *Popup) Running() bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	ended := p.ended
	p.mu.Unlock()
	return !ended && (p.alive == nil || p.alive())
}

// End closes it (if it's still up).
func (p *Popup) End() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ended {
		return
	}
	p.ended = true
	if p.end != nil && (p.alive == nil || p.alive()) {
		p.end()
	}
}

// endTree ends pid's process group and every process descended from it,
// wherever they put themselves, and 2 s later kills what's still there: the
// group again (a dialog started while the first signal went out was missed
// by it and left an orphan, desktop-round-9: dialogs left after a burst
// whose popups the log said were closed) and every process of the tree.
// (A group's number isn't given to a new process while the group has a
// member; and once it's empty, macOS hands out process numbers in turn up
// to 99,999, so 2 s later it isn't someone else's yet.)
func endTree(pid int) {
	tree := descendants(uint32(pid))
	syscall.Kill(-pid, syscall.SIGTERM)
	for _, e := range tree {
		syscall.Kill(int(e.PID), syscall.SIGTERM)
	}
	go func() {
		time.Sleep(2 * time.Second)
		syscall.Kill(-pid, syscall.SIGKILL)
		if len(tree) == 0 {
			return
		}
		now, err := procinfo.Snapshot()
		if err != nil {
			return
		}
		for _, e := range tree {
			// The same process still (not a new one given its number).
			if n, ok := now[e.PID]; ok && n.CreateTime == e.CreateTime && n.Exe == e.Exe {
				syscall.Kill(int(e.PID), syscall.SIGKILL)
			}
		}
	}()
}

// descendants lists every process started from root (children, theirs…).
func descendants(root uint32) []procinfo.Entry {
	snap, err := procinfo.Snapshot()
	if err != nil {
		return nil
	}
	kids := map[uint32][]uint32{}
	for pid, e := range snap {
		if pid != e.PPID {
			kids[e.PPID] = append(kids[e.PPID], pid)
		}
	}
	var out []procinfo.Entry
	seen := map[uint32]bool{root: true}
	queue := []uint32{root}
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		for _, c := range kids[p] {
			if !seen[c] {
				seen[c] = true
				out = append(out, snap[c])
				queue = append(queue, c)
			}
		}
	}
	return out
}
