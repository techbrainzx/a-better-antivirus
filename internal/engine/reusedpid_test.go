package engine

import (
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

// reuseOps: the reader quits partway through ABA's judging and its number
// goes straight to another program (an innocent one, started by root):
// after `after` look-ups of the number's start time, the number is that
// program's. A reader frozen before then can't quit (it stays the reader).
// Everything done to, or read off, the number after the swap is noted.
type reuseOps struct {
	*quitOps
	pid, created, other int64
	innocent            string
	after               int

	mu       sync.Mutex
	looks    int
	swapped  bool
	held     bool // the reader was frozen before it could quit
	misdeeds []string
}

func (r *reuseOps) swap() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.swapped
}

func (r *reuseOps) misdeed(what string) {
	r.mu.Lock()
	r.misdeeds = append(r.misdeeds, what)
	r.mu.Unlock()
}

func (r *reuseOps) CreateTime(pid uint32) int64 {
	if int64(pid) != r.pid {
		return r.quitOps.CreateTime(pid)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.swapped && !r.held && r.looks >= r.after {
		r.swapped = true
	}
	r.looks++
	if r.swapped {
		return r.other
	}
	return r.created
}

func (r *reuseOps) ImagePath(pid uint32) (string, error) {
	if int64(pid) == r.pid && r.swap() {
		return r.innocent, nil
	}
	return r.quitOps.ImagePath(pid)
}

func (r *reuseOps) SuspendTree(pid uint32) ([]uint32, error) {
	out, err := r.quitOps.SuspendTree(pid)
	if int64(pid) == r.pid {
		r.mu.Lock()
		if !r.swapped {
			r.held = true
		}
		r.mu.Unlock()
	}
	return out, err
}

func (r *reuseOps) Forensics(pid uint32, p *alerts.Process) {
	if int64(pid) == r.pid && r.swap() {
		r.misdeed("looked into the innocent program's process")
		p.Image, p.CommandLine = r.innocent, r.innocent+" 777"
	}
	r.quitOps.Forensics(pid, p)
}

func (r *reuseOps) KillTree(pid uint32) error {
	if int64(pid) == r.pid && r.swap() {
		r.misdeed("ended the innocent program")
	}
	return r.quitOps.KillTree(pid)
}

func (r *reuseOps) CutProcesses(pids []uint32) (bool, error) {
	for _, p := range pids {
		if int64(p) == r.pid && r.swap() && !r.quitOps.frozen(p) {
			r.misdeed("cut the innocent program off")
		}
	}
	return r.quitOps.CutProcesses(pids)
}

// Test 2026-12-10 (Linux, instant freeze off): cat read a bait and quit, and
// sleep got its number 4.7 ms later; ABA named sleep as the reader, froze
// it and cut it off. Whenever the number changes hands while ABA judges the
// read (at every look-up of it in turn), nothing of the other program is
// frozen and left frozen, ended, cut off, looked into or named.
func TestReusedNumberNeverTouched(t *testing.T) {
	innocent := "/usr/bin/sleep"
	if runtime.GOOS == "windows" {
		innocent = `C:\Windows\System32\timeout.exe`
	}
	const pid, created = 4000000011, 7
	quit := 0 // tries where the reader quit before it was frozen
	for after := 0; after < 40; after++ {
		e, g, own, bait := quitEngine(t)
		g.images[pid] = own
		r := &reuseOps{quitOps: g, pid: pid, created: created, other: created + 1, innocent: innocent, after: after}
		e.Ops = r
		e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: bait, PID: pid, Image: own, Created: created})
		if p := g.panics(); len(p) > 0 {
			t.Fatalf("after %d looks: crashed: %s", after, p[0])
		}
		for _, m := range r.misdeeds {
			t.Errorf("after %d looks: %s", after, m)
		}
		if r.swap() && g.frozen(pid) {
			t.Errorf("after %d looks: the innocent program is left frozen", after)
		}
		as := g.alerts()
		if len(as) != 1 {
			t.Fatalf("after %d looks: %d alerts: %s", after, len(as), alertWords(as))
		}
		a := as[0]
		if a.Process == nil || a.Process.Image != own || strings.Contains(a.Title, "sleep") || strings.Contains(a.Title, "timeout") {
			t.Errorf("after %d looks: the alert names %+v (%q)", after, a.Process, a.Title)
		}
		if r.swap() && !r.held {
			quit++
		}
		if r.swap() && !r.held && !a.Process.Exited {
			t.Errorf("after %d looks: the reader that quit isn't marked as having exited", after)
		}
	}
	if quit == 0 {
		t.Fatal("the reader never quit before it was frozen: nothing tested")
	}
}
