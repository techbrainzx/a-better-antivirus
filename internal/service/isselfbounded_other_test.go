//go:build !windows

package service

import (
	"testing"
	"time"
)

// Round 7 (item 4a): isSelf's look at a file is bounded on macOS and Linux
// (Windows' always was): a file that doesn't answer isn't ABA's, once
// selfLookWait has passed, and the bait event's handling goes on.
func TestIsSelfGivesUpOnAFileThatDoesntAnswer(t *testing.T) {
	defer func(w time.Duration, f func(*server, string) string) { selfLookWait, selfLook = w, f }(selfLookWait, selfLook)
	selfHashOnce.Do(func() {})
	hung := make(chan struct{})
	defer close(hung)
	selfLook = func(*server, string) string { <-hung; return selfHash }
	selfLookWait = 100 * time.Millisecond
	s := &server{}
	start := time.Now()
	if s.isSelf("/Volumes/share/stuck") {
		t.Fatal("a file that doesn't answer counted as ABA's")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("waited %v", d)
	}
}
