package engine

import (
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// Final Mac run's re-check, row 17: a typed command's catch was put down to
// the shell window it was typed into (the command had ended), the person
// let it run, and two later cats typed into the same window, of two other
// baits, were added to that alert quietly. "Let it run" lets go what was
// caught; the window's later commands are judged on their own. What the
// caught command did before the answer (a late event of its read) is still
// that catch's.
func TestLetRunOnATypedWindowCoversNotItsLaterCommands(t *testing.T) {
	e, o, own, _, baits := answeredWorld(t)
	const win, before, later = 4031, 4040, 4041
	tool := "/bin/cat"
	if runtime.GOOS == "windows" {
		tool = `C:\Windows\System32\findstr.exe`
	}
	o.images[win] = own
	old := typedWindowOf
	typedWindowOf = func(_ *classify.Classifier, p uint32, _ string) (string, bool) { return "zsh in Terminal", p == win }
	defer func() { typedWindowOf = old }()
	put := func(path string, at time.Time) {
		e.HandleAccess(&detect.Access{Time: at, Op: detect.OpRead, Path: path, PID: win, Image: own, Created: o.CreateTime(win), Opener: tool})
	}
	put(baits[0], time.Now())
	as := o.alerts()
	if len(as) != 1 || as[0].TypedWindow == nil {
		t.Fatalf("the catch: %s", alertWords(as))
	}
	a := as[0]
	typedAt := time.Now()
	time.Sleep(10 * time.Millisecond)
	sayMine(o, a, win)
	e.RefreshAnswered()
	answered := time.Now()
	oldAt := startedAt
	startedAt = func(ct int64) time.Time {
		switch ct {
		case o.CreateTime(before):
			return typedAt
		case o.CreateTime(later):
			return answered.Add(time.Second)
		}
		return time.Time{}
	}
	defer func() { startedAt = oldAt }()

	// The caught command's own read, heard of late: that catch's, quietly.
	put(baits[1], typedAt)
	if got := byID(o); len(got) != 1 || len(got[a.ID].Baits) != 2 {
		t.Fatalf("a late event of what was caught: %s", alertWords(o.alerts()))
	}
	// A command typed into the window after the answer, put down to it.
	put(baits[2], answered.Add(time.Second))
	if got := byID(o); len(got) != 2 || len(got[a.ID].Baits) != 2 {
		t.Fatalf("a later command typed into the window: %s", alertWords(o.alerts()))
	}
	// A program the window started after the answer, still running.
	w := procinfo.Ancestor{PID: win, Image: own, CreateTime: o.CreateTime(win)}
	o.images[later], o.parents[later] = tool, []procinfo.Ancestor{w}
	o.logMu.Lock()
	o.logs = nil
	o.logMu.Unlock()
	read(e, later, tool, baits[3])
	if got := byID(o); len(got[a.ID].Baits) != 2 {
		t.Fatalf("a later program of the window was added to the answered alert: %s", alertWords(o.alerts()))
	}
	o.logMu.Lock()
	logs := append([]string(nil), o.logs...)
	o.logMu.Unlock()
	for _, l := range logs {
		if strings.Contains(l, "added to that alert quietly") {
			t.Fatalf("logged: %s", l)
		}
	}
	// One it started before the answer (typed while the catch waited) is
	// still part of it.
	o.images[before], o.parents[before] = tool, []procinfo.Ancestor{w}
	read(e, before, tool, baits[0])
	if got := byID(o); len(got[a.ID].Baits) < 2 {
		t.Fatalf("before the answer: %s", alertWords(o.alerts()))
	}
}
