package service

// One log line per bait open, rate-limited.
//
// Round 6 on the emulated PC (2026-12-09) saw bait after bait opened for 17
// minutes, each open held for seconds, and the log never said who opened
// them. Now every open the service handles says who opened it, how it was
// judged and how long it was held. A wave of opens (an indexer, a backup, a
// stealer) mustn't flood the log, though: past openLogMax lines a minute the
// rest are counted, by program, and said in one line when the minute ends.

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// openLogMax is how many open lines a minute are written in full. Over it,
// a program's first line of the minute is still written (test 2026-12-10:
// certutil.exe's one open was folded into "144 more", behind 143 of ABA's
// own looks, and its line never seen), and ABA's own looks never use up the
// minute's lines: past their first, they're only counted.
const openLogMax = 40

// openLogSelf is who ABA's own looks are written under (see openDone).
const openLogSelf = "ABA's service"

type openLog struct {
	logf func(format string, args ...any)
	now  func() time.Time            // (tests)
	at   func(time.Duration, func()) // (tests) time.AfterFunc

	mu      sync.Mutex
	start   time.Time       // this minute's start
	n       int             // lines written this minute
	skipped map[string]int  // program -> opens not written this minute
	written map[string]bool // programs with a line this minute
	flush   bool            // a summary is due at the minute's end
}

func (l *openLog) clock() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

// line writes text, or counts it under who when this minute's lines are used up.
func (l *openLog) line(who, text string) {
	l.mu.Lock()
	now := l.clock()
	if now.Sub(l.start) >= time.Minute {
		l.summaryLocked()
		l.start, l.n, l.written = now, 0, nil
	}
	first := !l.written[who]
	if first || (who != openLogSelf && l.n < openLogMax) {
		if l.written == nil {
			l.written = map[string]bool{}
		}
		l.written[who] = true
		if who != openLogSelf {
			l.n++
		}
		l.mu.Unlock()
		l.logf("%s", text)
		return
	}
	if l.skipped == nil {
		l.skipped = map[string]int{}
	}
	l.skipped[who]++
	if !l.flush {
		l.flush = true
		at := l.at
		if at == nil {
			at = func(d time.Duration, f func()) { time.AfterFunc(d, f) }
		}
		at(l.start.Add(time.Minute).Sub(now), func() {
			l.mu.Lock()
			l.summaryLocked()
			l.mu.Unlock()
		})
	}
	l.mu.Unlock()
}

// summaryLocked says how many opens weren't written, by program. Call with mu held.
func (l *openLog) summaryLocked() {
	l.flush = false
	if len(l.skipped) == 0 {
		return
	}
	total := 0
	var who []string
	for w, n := range l.skipped {
		total += n
		who = append(who, w)
	}
	sort.Slice(who, func(i, j int) bool {
		if l.skipped[who[i]] != l.skipped[who[j]] {
			return l.skipped[who[i]] > l.skipped[who[j]]
		}
		return who[i] < who[j]
	})
	var parts []string
	for i, w := range who {
		if i == 5 {
			parts = append(parts, fmt.Sprintf("%d more programs", len(who)-5))
			break
		}
		parts = append(parts, fmt.Sprintf("%s x%d", w, l.skipped[w]))
	}
	l.skipped = nil
	l.logf("bait opens: %d more in that minute not written one by one (%d a minute at most): %s", total, openLogMax, strings.Join(parts, ", "))
}

// openBy is who the open line names (names: each program woken, "path (pid
// N)"; how: how the guard decided). Several woken at once ("all woke") are
// the guard's candidates, not each a reader: any thread that began the same
// kind of wait in that half second is on its list (instant's latewake.go),
// and the event log names which one read. The final Windows run
// (2026-12-15): "by rd16a.exe and AnyDesk.exe" read as if AnyDesk had opened
// the bait too, while the alert, from the event log, named rd16a.exe alone.
func openBy(names []string, how string) string {
	switch {
	case len(names) == 0:
		return "an unnamed program"
	case len(names) > 1 && strings.HasPrefix(how, "all woke"):
		return strings.Join(names, " or ") + " (they woke together; the event log names which one read it)"
	}
	return strings.Join(names, " and ")
}
