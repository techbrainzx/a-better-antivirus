package service

import (
	"os"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// A tool a script ran, both quit before ABA looked, under a terminal's
// shell (this test, still running): the script's host is the reader, never
// the terminal's shell. A command typed into the terminal (ditto …, or
// sh -c '…') is put down to the terminal as before.
func TestScriptBehindGone(t *testing.T) {
	me := uint32(os.Getpid())
	start := time.Now().UnixMicro()
	// (Numbers no Mac gives: nothing real is looked at.)
	const tool, script, typed, shc, toolOfShc, reader, piped, toolOfPiped = 4000000101, 4000000102, 4000000103, 4000000104, 4000000105, 4000000106, 4000000107, 4000000108
	const cmdFile, updater, catOfUpdater = 4000000109, 4000000110, 4000000111
	procinfo.Remember(procinfo.RecentProcess{PID: script, PPID: me, Image: "/bin/bash", Args: []string{"/bin/sh", "/Users/me/bk.sh"}, Cwd: "/Users/me", Start: start})
	procinfo.Remember(procinfo.RecentProcess{PID: tool, PPID: script, Image: "/usr/bin/ditto", Args: []string{"ditto", "/Users/me/Documents", "/Volumes/B"}, Start: start + 1})
	procinfo.Remember(procinfo.RecentProcess{PID: typed, PPID: me, Image: "/usr/bin/ditto", Args: []string{"ditto", "/Users/me/Documents", "/Volumes/B"}, Start: start + 2})
	procinfo.Remember(procinfo.RecentProcess{PID: shc, PPID: me, Image: "/bin/sh", Args: []string{"sh", "-c", "ditto /Users/me/Documents /Volumes/B"}, Start: start + 3})
	procinfo.Remember(procinfo.RecentProcess{PID: toolOfShc, PPID: shc, Image: "/usr/bin/ditto", Args: []string{"ditto", "/Users/me/Documents", "/Volumes/B"}, Start: start + 4})
	procinfo.Remember(procinfo.RecentProcess{PID: reader, PPID: me, Image: "/bin/bash", Args: []string{"bash", "/Users/me/read.sh"}, Cwd: "/Users/me", Start: start + 5})
	// echo … | base64 -d | sh, pasted: the sh reads its code from the pipe.
	procinfo.Remember(procinfo.RecentProcess{PID: piped, PPID: me, Image: "/bin/sh", Args: []string{"sh"}, Start: start + 6})
	procinfo.Remember(procinfo.RecentProcess{PID: toolOfPiped, PPID: piped, Image: "/usr/bin/rsync", Args: []string{"rsync", "-a", "Documents/", "/tmp/rs3/"}, Start: start + 7})

	if p, img, ct := scriptBehindGone(tool); p != script || img != "/bin/bash" || ct != start {
		t.Fatalf("a script's tool: put down to %d %s %d, want the script's host %d", p, img, ct, script)
	}
	if p, _, _ := scriptBehindGone(typed); p != 0 {
		t.Fatalf("a command typed in the terminal goes to the terminal, got %d", p)
	}
	if p, _, _ := scriptBehindGone(toolOfShc); p != 0 {
		t.Fatalf("a typed sh -c runs no script: the terminal, got %d", p)
	}
	if p, _, ct := scriptBehindGone(reader); p != reader || ct != start+5 {
		t.Fatalf("a script host that read the bait itself stays the reader, got %d", p)
	}
	if p, img, ct := scriptBehindGone(toolOfPiped); p != piped || img != "/bin/sh" || ct != start+6 {
		t.Fatalf("a tool of a shell fed code through a pipe (base64 -d | sh): put down to %d %s, want that shell %d, never the terminal", p, img, piped)
	}
	// A .command file ran an unsigned updater, which had cat read the bait
	// and quit: the updater is the catch (exited-starter rule), not the
	// .command's shell.
	procinfo.Remember(procinfo.RecentProcess{PID: cmdFile, PPID: me, Image: "/bin/bash", Args: []string{"/bin/sh", "/tmp/u14.command"}, Cwd: "/Users/me", Start: start + 8})
	procinfo.Remember(procinfo.RecentProcess{PID: updater, PPID: cmdFile, Image: "/private/tmp/t/updater14", Args: []string{"/tmp/t/updater14"}, Start: start + 9})
	procinfo.Remember(procinfo.RecentProcess{PID: catOfUpdater, PPID: updater, Image: "/bin/cat", Args: []string{"/bin/cat", "/Users/me/Documents/my passwords.txt"}, Start: start + 10})
	if p, _, _ := scriptBehindGone(catOfUpdater); p != 0 {
		t.Fatalf("a tool an unsigned program ran: put down to %d, want none (the exited-starter rule names the program)", p)
	}
	// The same .command ran an unsigned program from Downloads that read the
	// bait itself and quit: that program is the catch, not the .command.
	const dlCmd, dlread = 4000000112, 4000000113
	procinfo.Remember(procinfo.RecentProcess{PID: dlCmd, PPID: me, Image: "/bin/bash", Args: []string{"/bin/sh", "/tmp/dl.command"}, Cwd: "/Users/me", Start: start + 11})
	procinfo.Remember(procinfo.RecentProcess{PID: dlread, PPID: dlCmd, Image: "/Users/me/Downloads/dlread", Args: []string{"/Users/me/Downloads/dlread"}, Start: start + 12})
	if p, _, _ := scriptBehindGone(dlread); p != 0 {
		t.Fatalf("an unsigned program that read the bait itself: put down to %d, want none (it is the catch)", p)
	}
	// A script's tool run through xargs is still the script's.
	const xs, xargs, catOfXargs = 4000000114, 4000000115, 4000000116
	procinfo.Remember(procinfo.RecentProcess{PID: xs, PPID: me, Image: "/bin/bash", Args: []string{"/bin/sh", "/Users/me/bk2.sh"}, Cwd: "/Users/me", Start: start + 13})
	procinfo.Remember(procinfo.RecentProcess{PID: xargs, PPID: xs, Image: "/usr/bin/xargs", Args: []string{"xargs", "cat"}, Start: start + 14})
	procinfo.Remember(procinfo.RecentProcess{PID: catOfXargs, PPID: xargs, Image: "/bin/cat", Args: []string{"cat", "/Users/me/Documents/my passwords.txt"}, Start: start + 15})
	if p, _, _ := scriptBehindGone(catOfXargs); p != xs {
		t.Fatalf("a script's cat run through xargs: put down to %d, want the script's host %d", p, xs)
	}
	if p, _, _ := scriptBehindGone(me); p != 0 {
		t.Fatal("a reader still running is never put down")
	}
}
