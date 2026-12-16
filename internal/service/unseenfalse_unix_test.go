//go:build !windows

package service

import (
	"os"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
)

// Final test phase (2026-12-15), false "read without ABA's watch seeing who
// read it" alerts. Each case: the read ABA did see (or made itself) is no
// alert; the real unseen read next to it still is.

// Mac line 1+ (Login Data, credentials.orig): the service's background check
// checksums a bait to know a copy of it among what a caught program left;
// the watch doesn't see ABA's own opens. Announced (baits.OwnRead), it's no
// alert; a read by anyone else before it still is.
func TestOwnReadIsNotUnseen(t *testing.T) {
	tr, files, reported := newTripFiles(t, "Login Data", "credentials.orig")
	prev := baits.OwnChange
	baits.OwnChange = tr.ownChange
	t.Cleanup(func() { baits.OwnChange = prev })
	time.Sleep(20 * time.Millisecond)
	done := baits.OwnRead(files[0])
	readFile(t, files[0]) // the background check's checksum
	done()
	recordsReads(t, files[0])
	if got := append(*reported, tr.check()...); len(got) != 0 {
		t.Fatalf("ABA's own read taken for an unseen one: %+v", got)
	}
	// The real case: read unseen, then ABA's own read of the same bait.
	readFile(t, files[1])
	done = baits.OwnRead(files[1])
	readFile(t, files[1])
	done()
	if got := append(*reported, tr.check()...); len(got) != 1 || got[0].Path != files[1] || got[0].Changed {
		t.Fatalf("a read before ABA's own: %+v", got)
	}
}

// Mac line 1+ (pass.txt): opening a document from Finder has macOS note it
// on the file (its "last opened" attribute): the status time changes, the
// last write doesn't. With the open seen, that's no "times were changed"
// alert, whether the bait recorded reads then (the read shows) or not
// (spent). Not seen, it still is; and times put back over a read that
// would show (the re-checker's case 2) still are, seen open or not.
func TestSeenOpenExplainsAttributeChange(t *testing.T) {
	attr := func(f string) { // (an attribute change: the status time only)
		time.Sleep(20 * time.Millisecond)
		if err := os.Chmod(f, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	// Records reads: TextEdit reads it, Launch Services notes the open.
	tr, files, _ := newTripFiles(t, "pass.txt", "other.txt")
	time.Sleep(20 * time.Millisecond)
	readFile(t, files[0])
	recordsReads(t, files[0])
	attr(files[0])
	tr.saw(files[0], time.Now(), 0)
	if h := tr.check(); len(h) != 0 {
		t.Fatalf("a seen open with its attribute noted: %+v", h)
	}
	// Spent already (read and judged before): the attribute alone.
	attr(files[0])
	tr.saw(files[0], time.Now(), 0)
	if h := tr.check(); len(h) != 0 {
		t.Fatalf("a seen open of a spent bait with its attribute noted: %+v", h)
	}
	// Not seen: still said.
	attr(files[1])
	readFile(t, files[1])
	if h := tr.check(); len(h) != 1 || h[0].Path != files[1] {
		t.Fatalf("not seen: %+v", h)
	}
	// While the watch is partly blind: said at once, seen or not.
	tr2, f2, _ := newTripFiles(t, "pass.txt")
	tr2.setStrict(true)
	attr(f2[0])
	tr2.saw(f2[0], time.Now(), 0)
	if h := tr2.check(); len(h) != 1 || !h[0].Changed {
		t.Fatalf("partly blind: %+v", h)
	}
}

// Linux line 3b: VS Code was frozen while it had the bait open; the bait
// was made sensitive again meanwhile (that forgets the opens seen before),
// and once "It's mine" let it go it read on through the open it had, with
// nothing new for the watch to see. The app thaws it itself and only then
// tells the service, so it has read on before the service hears of it: the
// health check's look (lookAtBaits) credits the let-go programs first, and
// the read is no alert (re-check: the credit came after the look). A read by
// another program of a bait the let-go one never opened still is.
func TestReleasedOpenerReadsOn(t *testing.T) {
	const vscode = 102095
	_, files, _ := newTripFiles(t, "sitemanager.xml", "other.xml") // (its baits)
	var letGo []uint32
	s := &server{letGo: func() []uint32 { l := letGo; letGo = nil; return l }}
	var reported []atimeHit
	tr := &s.trip
	tr.report = func(h []atimeHit) { reported = append(reported, h...) }
	tr.arm(files)
	time.Sleep(20 * time.Millisecond)
	tr.saw(files[0], time.Now(), vscode) // caught opening it
	readFile(t, files[0])                // the first bytes, before the freeze
	recordsReads(t, files[0])
	if h := tr.check(); len(h) != 0 {
		t.Fatalf("the seen read: %+v", h)
	}
	tr.mu.Lock() // (its re-arm comes due while it's frozen)
	tr.rearm(files[0])
	tr.mu.Unlock()
	time.Sleep(20 * time.Millisecond)
	readFile(t, files[0])    // It's mine: thawed by the app, it reads on at once
	letGo = []uint32{vscode} // then the service hears of the release
	s.lookAtBaits()()        // and its health check looks
	if got := append(reported, tr.check()...); len(got) != 0 {
		t.Fatalf("the let-go program's read through its open: %+v", got)
	}
	// Another program let go: a bait VS Code never opened, read unseen, is
	// still said.
	readFile(t, files[1])
	letGo = []uint32{4242}
	s.lookAtBaits()()
	if got := append(reported, tr.check()...); len(got) != 1 || got[0].Path != files[1] {
		t.Fatalf("an unseen read of another bait: %+v", got)
	}
}
