package service

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// A wave of bait opens writes at most openLogMax lines a minute; the rest
// are counted by program and said in one line when the minute ends.
func TestOpenLogIsRateLimited(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var lines []string
	var due func()
	l := &openLog{
		logf: func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) },
		now:  func() time.Time { return now },
		at:   func(d time.Duration, f func()) { due = f },
	}
	// 500 opens in 50 s by an indexer, and 10 by a backup tool.
	for i := 0; i < 500; i++ {
		l.line("SearchProtocolHost.exe", fmt.Sprintf("bait open %d", i))
		if i%50 == 0 {
			l.line("backup.exe", "bait open by backup")
		}
		now = now.Add(100 * time.Millisecond)
	}
	if len(lines) != openLogMax {
		t.Fatalf("%d lines in the first minute, want %d", len(lines), openLogMax)
	}
	if due == nil {
		t.Fatal("no summary due at the minute's end")
	}
	due() // the minute ends
	last := lines[len(lines)-1]
	if !strings.Contains(last, "470 more in that minute") || !strings.Contains(last, "SearchProtocolHost.exe x461") || !strings.Contains(last, "backup.exe x9") {
		t.Fatalf("summary: %q", last)
	}
	// The next minute writes lines again.
	now = now.Add(time.Minute)
	l.line("x.exe", "a later open")
	if lines[len(lines)-1] != "a later open" {
		t.Fatalf("next minute: %q", lines[len(lines)-1])
	}
}

// Past the minute's lines, a program's first open is still written, and
// ABA's own looks never use up the lines (test 2026-12-10: certutil.exe's one
// open was folded behind 143 of ABA's own looks).
func TestOpenLogNeverFoldsAFirstOpen(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var lines []string
	l := &openLog{
		logf: func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) },
		now:  func() time.Time { return now },
		at:   func(d time.Duration, f func()) {},
	}
	for i := 0; i < 143; i++ {
		l.line(openLogSelf, "ABA's own look")
	}
	for i := 0; i < openLogMax+10; i++ {
		l.line("SearchProtocolHost.exe", "indexer")
	}
	l.line("certutil.exe", "certutil's open")
	l.line("certutil.exe", "certutil again")
	own, idx, cert := 0, 0, 0
	for _, s := range lines {
		switch s {
		case "ABA's own look":
			own++
		case "indexer":
			idx++
		case "certutil's open":
			cert++
		case "certutil again":
			t.Fatal("a repeat past the minute's lines was written")
		}
	}
	if own != 1 || idx != openLogMax || cert != 1 {
		t.Fatalf("own %d (want 1), indexer %d (want %d: ABA's looks used none), certutil %d (want 1)", own, idx, openLogMax, cert)
	}
}

// Several programs woken at once are the guard's candidates, one of which
// read the bait (the final Windows run: AnyDesk named beside the reader).
func TestOpenByNamesCandidatesAsCandidates(t *testing.T) {
	two := []string{`C:\Users\bob\Downloads\rd16a.exe (pid 1196)`, `C:\Program Files (x86)\AnyDesk\AnyDesk.exe (pid 8876)`}
	if got := openBy(two, "all woke"); !strings.Contains(got, "rd16a.exe (pid 1196) or ") || !strings.Contains(got, "the event log names which one read it") {
		t.Fatalf("all woke: %q", got)
	}
	if got := openBy(two, "judged"); got != two[0]+" and "+two[1] {
		t.Fatalf("judged: %q", got)
	}
	if got := openBy(nil, "nobody woke"); got != "an unnamed program" {
		t.Fatalf("nobody: %q", got)
	}
}
