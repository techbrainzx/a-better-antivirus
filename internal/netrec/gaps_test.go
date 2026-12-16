package netrec

import (
	"testing"
	"time"
)

// Mac night 2026-12-10: when macOS drops events, a fork whose exec wasn't
// heard is never named as the program it was forked from (the shell); one
// whose exec was heard, or that started before the drop, keeps its name.
func TestForksUnseenSince(t *testing.T) {
	r := New()
	r.now = func() time.Time { return at(0) }
	r.Began(at(0), nil)
	r.now = func() time.Time { return at(30) }
	r.Started(400, 300, at(5), "/bin/zsh") // the Terminal shell
	r.Forked(410, 400, at(6), "/bin/zsh")  // a subshell, long before the drop
	r.Forked(500, 400, at(10), "/bin/zsh") // forked to run a starter: its exec was dropped
	r.Forked(510, 400, at(10.1), "/bin/zsh")
	r.Ran(510, at(10.1), "/usr/bin/git") // its exec heard
	r.Started(520, 400, at(10.2), "/tmp/t/tool")
	if n := r.ForksUnseenSince(at(9)); n != 1 {
		t.Fatalf("marked %d, want 1", n)
	}
	// (What each is taken to run, as a chain through a child of it shows.)
	parent := func(pid uint32, start float64) Forebear {
		t.Helper()
		r.Started(pid+1, pid, at(start+0.01), "/bin/cat")
		got := r.Lineage(pid+1, at(start+0.01), 1)
		if len(got) != 1 {
			t.Fatalf("no lineage for %d", pid)
		}
		return got[0]
	}
	if f := parent(500, 10); f.Image != "" || !f.Unseen {
		t.Fatalf("the fork whose exec was dropped: %+v", f)
	}
	if f := parent(410, 6); f.Image != "/bin/zsh" || f.Unseen {
		t.Fatalf("the subshell from before: %+v", f)
	}
	if f := parent(510, 10.1); f.Image != "/usr/bin/git" {
		t.Fatalf("the fork whose exec was heard: %+v", f)
	}
	if f := parent(520, 10.2); f.Image != "/tmp/t/tool" {
		t.Fatalf("heard by its exec: %+v", f)
	}
	// Its exec heard late after all: named again.
	r.Ran(500, at(10), "/tmp/t/updater")
	if f := parent(500, 10); f.Image != "/tmp/t/updater" || f.Unseen {
		t.Fatalf("exec heard after the mark: %+v", f)
	}
	if n := r.ForksUnseenSince(at(9)); n != 0 {
		t.Fatalf("marked again: %d", n)
	}
}

// Reviewer note on the gap watch: a process already named by its first exec
// whose SECOND exec macOS dropped kept its first name. On a gap every
// running process is looked at again: one that runs another program now is
// named by it; one unchanged, ended, or whose number is another process's
// now is left alone; an exec heard meanwhile wins.
func TestRecheckLivingAfterADroppedSecondExec(t *testing.T) {
	r := New()
	r.now = func() time.Time { return at(0) }
	r.Began(at(0), nil)
	r.now = func() time.Time { return at(30) }
	r.Started(400, 1, at(5), "/bin/zsh")
	r.Forked(500, 400, at(10), "/bin/zsh")
	r.Execed(500, at(10), "/bin/bash", "/bin/bash /tmp/t/run.sh") // its first exec, heard
	// (its second exec, to /tmp/t/stage2, dropped)
	r.Started(600, 400, at(11), "/usr/bin/git")  // unchanged
	r.Started(700, 400, at(12), "/tmp/t/gone")   // ended since, exit not heard
	r.Started(800, 400, at(13), "/tmp/t/old")    // its number is another process's now
	r.Forked(900, 400, at(14), "/bin/zsh")       // fork marked unseen, still running ...
	r.ForksUnseenSince(at(13.5))                 // ... the program it exec'd
	r.Started(950, 400, at(15), "/tmp/t/a")      // execs again while it is looked at
	r.Started(960, 1, at(1), "MENotificationAg") // known by its short name only (the look as the record began)

	live := map[uint32]struct {
		path  string
		start float64
	}{
		400: {"/bin/zsh", 5}, 500: {"/tmp/t/stage2", 10}, 600: {"/usr/bin/git", 11},
		800: {"/usr/bin/other", 20}, 900: {"/tmp/t/hidden", 14}, 950: {"/tmp/t/b", 15},
		960: {"/System/Library/Frameworks/MediaExtension.framework/Versions/A/Helpers/MENotificationAgent", 1},
	}
	checked, fixed, _ := r.RecheckLiving(func(pid uint32) (string, time.Time, bool) {
		if pid == 950 {
			r.Ran(950, at(15), "/tmp/t/c") // (heard meanwhile)
		}
		l, ok := live[pid]
		return l.path, at(l.start), ok
	})
	if checked != 6 || fixed != 2 {
		t.Fatalf("checked %d, fixed %d: want 6 looked at (not the ended one or the reused number), 2 corrected (500, 900; the short name is the same program)", checked, fixed)
	}
	name := func(pid uint32, start float64) Forebear {
		t.Helper()
		r.Started(pid+1, pid, at(start+0.01), "/bin/cat")
		got := r.Lineage(pid+1, at(start+0.01), 1)
		if len(got) != 1 {
			t.Fatalf("no lineage for %d", pid)
		}
		return got[0]
	}
	if f := name(500, 10); f.Image != "/tmp/t/stage2" || f.Unseen {
		t.Fatalf("second exec dropped: %+v, want named by what it runs now", f)
	}
	if got := r.CommandLineOf(500, at(10)); got != "" {
		t.Fatalf("its first program's command line kept: %q", got)
	}
	if f := name(900, 14); f.Image != "/tmp/t/hidden" || f.Unseen {
		t.Fatalf("unseen fork still running: %+v", f)
	}
	if f := name(600, 11); f.Image != "/usr/bin/git" {
		t.Fatalf("unchanged: %+v", f)
	}
	if f := name(700, 12); f.Image != "/tmp/t/gone" {
		t.Fatalf("ended: %+v", f)
	}
	if f := name(960, 1); f.Image != "/System/Library/Frameworks/MediaExtension.framework/Versions/A/Helpers/MENotificationAgent" {
		t.Fatalf("short name: %+v, want its path filled in", f)
	}
	if f := name(950, 15); f.Image != "/tmp/t/c" {
		t.Fatalf("exec heard meanwhile: %+v, want it to win", f)
	}
}
