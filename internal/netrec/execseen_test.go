package netrec

import (
	"slices"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// What a process was as it started running its program is kept with its
// start, told by when it started, and replaced by its next program's.
func TestExecSeen(t *testing.T) {
	t0 := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	r := New()
	r.Began(t0, nil)
	start := t0.Add(time.Second)
	r.Started(300, 100, start, "/usr/bin/bash")
	r.Execed(300, start, "/usr/bin/python3", "")
	r.ExecSeen(300, start, procinfo.Exec{Image: "/usr/bin/python3", Dev: 1, Ino: 2, Args: []string{"python3", "x.py"}, HasArgs: true, Cwd: "/home/u"})
	e, ok := r.ExecOf(300, start)
	if !ok || e.Ino != 2 || e.Cwd != "/home/u" || !slices.Equal(e.Args, []string{"python3", "x.py"}) || !e.HasArgs {
		t.Fatalf("%+v %v", e, ok)
	}
	if _, ok := r.ExecOf(300, start.Add(10*time.Second)); ok {
		t.Fatal("another process with that number")
	}
	r.Execed(300, start.Add(time.Millisecond), "/usr/bin/cat", "")
	if _, ok := r.ExecOf(300, start); ok {
		t.Fatal("its next program, not seen: nothing kept of the one before")
	}
	long := []string{"python3"}
	for i := 0; i < 100; i++ {
		long = append(long, string(make([]byte, 100)))
	}
	r.ExecSeen(300, start, procinfo.Exec{Image: "/usr/bin/python3", Args: long, HasArgs: true})
	if e, _ := r.ExecOf(300, start); e.HasArgs {
		t.Fatal("a command line cut short is no command line to go by")
	}
	if _, ok := (*Record)(nil).ExecOf(300, start); ok {
		t.Fatal("no record")
	}
}

// A start looked at more than LateLook after the kernel reported it (ABA
// behind a burst of starts) keeps no record of what it started as: by then
// it may have rewritten its command line, changed folder or re-pointed its
// file. Said once in the log, not once per start.
func TestLateLookIsNoRecord(t *testing.T) {
	t0 := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	r := New()
	r.Began(t0, nil)
	var now time.Time
	var logged []string
	seen, noted := 0, 0
	h := &execHandler{r: r,
		look: func(uint32) (string, string) { return "/usr/bin/python3", "python3 x.py" },
		seen: func(uint32) procinfo.Exec {
			seen++
			return procinfo.Exec{Image: "/usr/bin/python3", Dev: 1, Ino: 2, Args: []string{"python3", "x.py"}, HasArgs: true, Cwd: "/usr/share/x"}
		},
		now:    func() time.Time { return now },
		atName: func(uint32) { noted++ },
		logf:   func(f string, a ...any) { logged = append(logged, f) },
	}
	for i, c := range []struct {
		lag  time.Duration
		kept bool
	}{
		{20 * time.Microsecond, true},        // keeping up
		{LateLook, true},                     // just in time
		{LateLook + time.Microsecond, false}, // just too late
		{3400 * time.Microsecond, false},     // Python's fastest rewrite
		{200 * time.Millisecond, false},      // far behind
		{50 * time.Microsecond, true},        // caught up again
	} {
		pid := uint32(400 + i)
		at := t0.Add(time.Duration(i+1) * time.Second)
		r.Started(pid, 100, at, "/usr/bin/bash")
		now = at.Add(c.lag)
		h.exec(pid, at)
		if _, ok := r.ExecOf(pid, at); ok != c.kept {
			t.Errorf("lag %v: record kept %v, want %v", c.lag, ok, c.kept)
		}
		if _, img := r.RunningAt(pid, at.Add(time.Millisecond)); img != "/usr/bin/python3" {
			t.Errorf("lag %v: which program it runs isn't kept (%q)", c.lag, img)
		}
	}
	if seen != 3 {
		t.Errorf("looked at %d starts, want 3 (a late one isn't looked at)", seen)
	}
	if noted != 3 {
		t.Errorf("noted %d late starts at their name, want 3 (only the late ones, for the deleted-name rule)", noted)
	}
	if len(logged) != 1 || h.late != 3 {
		t.Errorf("logged %d times for %d late starts, want once", len(logged), h.late)
	}
}
