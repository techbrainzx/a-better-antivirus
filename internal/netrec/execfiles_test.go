package netrec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// scriptsEndInSh: the tests' made-up files are scripts when named *.sh.
func scriptsEndInSh(t *testing.T) {
	old := scriptFile
	scriptFile = func(p string) bool { return strings.HasSuffix(p, ".sh") }
	t.Cleanup(func() { scriptFile = old })
}

// startedBySystemd is the try-29 shape (Linux, 2026-12-10): the person's
// systemd forks 500, which runs systemd-executor, which runs the starter;
// the starter forks 501 (sh -c "…cat the bait") and quits within
// milliseconds, before its exec report is read.
func startedBySystemd(t *testing.T) *Record {
	t.Helper()
	r := New()
	r.now = func() time.Time { return at(0) }
	r.Started(1000, 1, t0.Add(-time.Hour), "/usr/lib/systemd/systemd")
	r.Began(at(0), nil)
	r.now = func() time.Time { return at(30) }
	r.Started(500, 1000, at(10), "")
	r.Execed(500, at(10.001), "/usr/lib/systemd/systemd-executor", "")
	return r
}

// An exec whose program couldn't be seen is never dropped: the process no
// longer counts as running what it ran before (a protected program, which
// named the system as what started a stealer's reader).
func TestExecUnseenNeverKeepsThePreviousProgram(t *testing.T) {
	r := startedBySystemd(t)
	if !r.ExecUnseen(500, at(10.002), "updater5") {
		t.Fatal("unseen exec of a process on the record not taken")
	}
	r.Started(501, 500, at(10.003), "")
	r.Exited(500, at(10), at(10.004))
	got := r.Lineage(501, at(10.003), 4)
	if len(got) == 0 || got[0].PID != 500 {
		t.Fatalf("lineage = %+v", got)
	}
	if got[0].Image != "" || !got[0].Unseen || got[0].Comm != "updater5" {
		t.Fatalf("the starter, gone before it was seen: %+v (never systemd-executor)", got[0])
	}
	// What it forked ran its program, not systemd-executor's, until it ran its own.
	if _, img := r.RunningAt(501, at(10.003)); img == "/usr/lib/systemd/systemd-executor" {
		t.Fatalf("the fork took the program from before the exec: %q", img)
	}
	// Unknown process: false, nothing made up.
	if r.ExecUnseen(9999, at(10), "x") {
		t.Fatal("unseen exec of an unknown process taken")
	}
}

// The file it ran (fanotify's exec open) names it, whether it comes before
// or after the exec's report.
func TestExecFileNamesAnUnseenExec(t *testing.T) {
	const starter = "/tmp/t/29/updater5"
	for _, fileFirst := range []bool{true, false} {
		r := startedBySystemd(t)
		if fileFirst {
			r.ExecFile(500, at(10.0015), starter)
		}
		r.ExecUnseen(500, at(10.002), "updater5")
		if !fileFirst {
			r.ExecFile(500, at(10.05), starter)
		}
		r.ExecFile(500, at(10.051), "/usr/lib/ld-linux-aarch64.so.1") // (the loader: never the program)
		r.Started(501, 500, at(10.003), "")
		got := r.Lineage(501, at(10.003), 4)
		if len(got) == 0 || got[0].Image != starter || got[0].Unseen {
			t.Fatalf("file first %v: lineage = %+v", fileFirst, got)
		}
	}
}

// A script: the script's file is opened, then its interpreter's. The
// program is the interpreter, with the script on its command line (as a
// script host's exec is kept when it's seen).
func TestExecFileScript(t *testing.T) {
	scriptsEndInSh(t)
	r := startedBySystemd(t)
	r.ExecUnseen(500, at(10.002), "run.sh")
	r.ExecFile(500, at(10.01), "/home/u/Downloads/run.sh")
	r.ExecFile(500, at(10.011), "/usr/bin/bash")
	r.ExecFile(500, at(10.012), "/lib/ld-linux-x86-64.so.2")
	r.Started(501, 500, at(10.003), "")
	got := r.Lineage(501, at(10.003), 4)
	if len(got) == 0 || got[0].Image != "/usr/bin/bash" || got[0].CmdLine != "/usr/bin/bash /home/u/Downloads/run.sh" {
		t.Fatalf("lineage = %+v", got)
	}
}

// A file heard late for an exec seen through /proc is that exec's: it
// never names a later exec that couldn't be seen, nor one long after.
func TestExecFileLateOrOldNamesNothing(t *testing.T) {
	r := startedBySystemd(t)
	r.ExecFile(500, at(10.002), "/usr/lib/systemd/systemd-executor") // (late: its exec was seen at 10.001)
	r.ExecUnseen(500, at(13), "updater5")                            // a later exec, 3 s on
	r.Started(501, 500, at(13.001), "")
	if got := r.Lineage(501, at(13.001), 4); len(got) == 0 || got[0].Image != "" || !got[0].Unseen {
		t.Fatalf("lineage = %+v", got)
	}
	// A file from long before an unseen exec isn't its.
	r2 := startedBySystemd(t)
	r2.ExecFile(500, at(5), "/tmp/old")
	r2.ExecUnseen(500, at(10.002), "")
	r2.Started(501, 500, at(10.003), "")
	if got := r2.Lineage(501, at(10.003), 4); len(got) == 0 || got[0].Image != "" {
		t.Fatalf("an old file named it: %+v", got)
	}
	// Kept waiting files are bounded.
	r3 := New()
	r3.now = func() time.Time { return at(1) }
	for i := 0; i < maxExecFiles*3; i++ {
		r3.ExecFile(uint32(10000+i), at(1), "/x")
	}
	if len(r3.files) > maxExecFiles {
		t.Fatalf("%d exec files kept", len(r3.files))
	}
}

// The orders the two ways' reports really come in: systemd-executor's own
// file heard only after the starter's exec report (never names the
// starter), and the starter's file heard before even systemd-executor's
// exec report was read (still names the starter).
func TestExecFileOrders(t *testing.T) {
	const executor, starter = "/usr/lib/systemd/systemd-executor", "/tmp/t/29/updater5"
	r := startedBySystemd(t)
	r.ExecUnseen(500, at(10.002), "updater5")
	r.ExecFile(500, at(10.03), executor) // (late)
	r.Started(501, 500, at(10.003), "")
	if got := r.Lineage(501, at(10.003), 4); len(got) == 0 || got[0].Image != "" || !got[0].Unseen {
		t.Fatalf("a late file of the exec before named it: %+v", got)
	}
	r.ExecFile(500, at(10.04), starter)
	if got := r.Lineage(501, at(10.003), 4); len(got) == 0 || got[0].Image != starter {
		t.Fatalf("lineage = %+v", got)
	}

	r = New()
	r.now = func() time.Time { return at(0) }
	r.Started(1000, 1, t0.Add(-time.Hour), "/usr/lib/systemd/systemd")
	r.Began(at(0), nil)
	r.now = func() time.Time { return at(30) }
	r.Started(500, 1000, at(10), "")
	r.ExecFile(500, at(10.0005), executor)
	r.ExecFile(500, at(10.0015), starter) // (both files before either exec report)
	r.Execed(500, at(10.001), executor, "")
	r.ExecUnseen(500, at(10.002), "updater5")
	r.Started(501, 500, at(10.003), "")
	if got := r.Lineage(501, at(10.003), 4); len(got) == 0 || got[0].Image != starter {
		t.Fatalf("files first: lineage = %+v", got)
	}
}

// macOS: a fork is heard with its parent's program (a shell's child is the
// shell until it runs what was typed); its exec report names its own, and
// the record takes it (it kept the shell, 2026-12-10).
func TestExecedSinceAfterFork(t *testing.T) {
	r := New()
	r.now = func() time.Time { return at(0) }
	r.Started(100, 1, t0.Add(-time.Hour), "/bin/zsh")
	r.Began(at(0), nil)
	r.now = func() time.Time { return at(30) }
	r.Started(500, 100, at(10), "/bin/zsh") // the fork
	r.Started(500, 100, at(10), "/Users/u/Downloads/updater5")
	r.ExecedSince(500, at(10), "/Users/u/Downloads/updater5")
	if _, img := r.RunningAt(500, at(10)); img != "/Users/u/Downloads/updater5" {
		t.Fatalf("after fork and exec: %q", img)
	}
	r.Started(501, 500, at(10.5), "/Users/u/Downloads/updater5")
	r.Exited(500, at(10), at(10.6))
	if got := r.Lineage(501, at(10.5), 2); len(got) == 0 || got[0].Image != "/Users/u/Downloads/updater5" {
		t.Fatalf("lineage = %+v", got)
	}
	r.ExecedSince(9999, at(10), "/x") // (unknown: nothing)
}

// The kernel reports the exec open of an exec that then fails (an argument
// list too long: Linux test, 2026-12-10). A stealer that ran, then tried to
// run a trusted program that way before it quit, has two files heard for one
// exec: never named by the one it didn't run, in either order; unknown, as
// nobody vouches for it. Nor a script's: a third file after its interpreter.
func TestExecFileFailedExecNamesNothing(t *testing.T) {
	scriptsEndInSh(t)
	const stealer, firefox = "/tmp/t/29/updater5", "/usr/bin/firefox"
	for _, c := range []struct {
		name  string
		files []string
	}{
		{"ran, then a failed exec", []string{stealer, firefox}},
		{"a failed exec, then ran", []string{firefox, stealer}},
		{"script, interpreter, then a failed exec", []string{"/home/u/Downloads/run.sh", "/usr/bin/bash", firefox}},
	} {
		for _, fileFirst := range []bool{true, false} {
			r := startedBySystemd(t)
			r.now = func() time.Time { return at(10.1) } // (files kept waiting aren't stale)
			if fileFirst {
				for i, f := range c.files {
					r.ExecFile(500, at(10.0015+float64(i)/1e4), f)
				}
			}
			r.ExecUnseen(500, at(10.002), "updater5")
			if !fileFirst {
				for i, f := range c.files {
					r.ExecFile(500, at(10.05+float64(i)/1e3), f)
				}
			}
			r.Started(501, 500, at(10.003), "")
			got := r.Lineage(501, at(10.003), 4)
			if len(got) == 0 || got[0].Image != "" || !got[0].Unseen || got[0].CmdLine != "" {
				t.Errorf("%s (files first %v): lineage = %+v, want the starter unknown", c.name, fileFirst, got)
			}
		}
	}
	// The same file twice (heard both ways) is still one.
	r := startedBySystemd(t)
	r.ExecFile(500, at(10.0015), stealer)
	r.ExecUnseen(500, at(10.002), "updater5")
	r.ExecFile(500, at(10.05), stealer)
	r.Started(501, 500, at(10.003), "")
	if got := r.Lineage(501, at(10.003), 4); len(got) == 0 || got[0].Image != stealer {
		t.Fatalf("one file heard twice: lineage = %+v", got)
	}
	// Its next exec starts afresh.
	r.ExecUnseen(500, at(14), "next")
	r.ExecFile(500, at(14.01), "/usr/bin/true")
	r.Started(502, 500, at(14.02), "")
	if got := r.Lineage(502, at(14.02), 4); len(got) == 0 || got[0].Image != "/usr/bin/true" {
		t.Fatalf("next exec: lineage = %+v", got)
	}
}

// scriptFile reads the file's first bytes: #! is a script; a program, an
// empty or missing file is not.
func TestScriptFile(t *testing.T) {
	d := t.TempDir()
	for name, c := range map[string]struct {
		body string
		want bool
	}{"run.sh": {"#!/bin/sh\necho\n", true}, "prog": {"\x7fELF\x02\x01", false}, "empty": {"", false}, "one": {"#", false}} {
		p := filepath.Join(d, name)
		if err := os.WriteFile(p, []byte(c.body), 0o755); err != nil {
			t.Fatal(err)
		}
		if got := scriptFile(p); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	if scriptFile(filepath.Join(d, "gone")) {
		t.Error("a missing file taken for a script")
	}
}
