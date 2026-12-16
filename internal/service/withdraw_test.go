package service

import (
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// An answered alert's notification is taken down, whatever answered it (the
// service only looks at the alert's file); a newer alert still waiting
// keeps its own; one nobody answered for a day is let be.
func TestAnsweredAlertsNotificationTakenDown(t *testing.T) {
	now := time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	answered := map[string]bool{}
	var took []string
	n := &noteSet{every: -1, now: func() time.Time { return now },
		answered: func(id string) bool { mu.Lock(); defer mu.Unlock(); return answered[id] },
		withdraw: func(id string) { took = append(took, id) }}

	n.add("20261210-145900-aaaa") // three catches, stacked
	n.add("20261210-145930-bbbb")
	n.add("20261210-150000-cccc")
	n.add("DEMO")          // not an alert's ID: never looked after
	n.add("x; rm -rf / #") // nor this
	if got := n.waiting(); got != 3 {
		t.Fatalf("looked after %d, want 3", got)
	}
	if got := n.check(); len(got) != 0 || len(took) != 0 {
		t.Fatalf("nothing answered yet, took down %v", took)
	}

	// Two answered (by `aba kill`, by the app: both end in the file).
	answered["20261210-145900-aaaa"], answered["20261210-145930-bbbb"] = true, true
	n.check()
	sort.Strings(took)
	if strings.Join(took, " ") != "20261210-145900-aaaa 20261210-145930-bbbb" {
		t.Fatalf("took down %v", took)
	}
	if n.waiting() != 1 {
		t.Fatalf("the newer alert, still waiting, should stay looked after")
	}
	// Taken down once only.
	took = nil
	n.check()
	if len(took) != 0 {
		t.Fatalf("taken down twice: %v", took)
	}

	// A day on, nobody answered: let be (its notification stays).
	now = now.Add(25 * time.Hour)
	n.check()
	if len(took) != 0 || n.waiting() != 0 {
		t.Fatalf("an unanswered alert's notification was taken down (%v) or still looked after (%d)", took, n.waiting())
	}
}

// Shown again (the came-back toast of an alert still waiting), it's looked
// after from then.
func TestNoteShownAgainStartsItsDayAgain(t *testing.T) {
	now := time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC)
	n := &noteSet{every: -1, now: func() time.Time { return now }, answered: func(string) bool { return false }}
	n.add("20261210-150000-cccc")
	now = now.Add(23 * time.Hour)
	n.add("20261210-150000-cccc")
	now = now.Add(2 * time.Hour)
	n.check()
	if n.waiting() != 1 {
		t.Fatalf("shown again an hour ago, but forgotten")
	}
}

// The watch runs only while a notification waits, and stops by itself.
func TestNoteWatchStopsWhenNothingWaits(t *testing.T) {
	done := make(chan string, 1)
	n := &noteSet{every: 10 * time.Millisecond, answered: func(string) bool { return true },
		withdraw: func(id string) { done <- id }}
	n.add("20261210-150000-cccc")
	select {
	case id := <-done:
		if id != "20261210-150000-cccc" {
			t.Fatalf("took down %q", id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("never taken down")
	}
	for i := 0; i < 100; i++ {
		n.mu.Lock()
		ticking := n.ticking
		n.mu.Unlock()
		if !ticking {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("still ticking with nothing to look after")
}
