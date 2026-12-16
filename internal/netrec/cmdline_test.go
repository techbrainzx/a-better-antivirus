package netrec

import (
	"testing"
	"time"
)

// A command line kept for a process that started (a copy tool's, a script
// host's) is told by when it started, never by its number alone.
func TestCommandLineOf(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	r := New()
	r.Began(t0, nil)
	r.Started(300, 100, t0.Add(time.Second), "/usr/bin/ditto")
	r.SawCommandLine(300, t0.Add(time.Second), "ditto /Users/me/Documents /Volumes/B")
	r.Exited(300, t0.Add(time.Second), t0.Add(2*time.Second))
	r.Started(300, 100, t0.Add(10*time.Second), "/usr/bin/curl") // (its number again: someone else)
	if got := r.CommandLineOf(300, t0.Add(time.Second)); got != "ditto /Users/me/Documents /Volumes/B" {
		t.Fatalf("the copy tool's command: %q", got)
	}
	if got := r.CommandLineOf(300, t0.Add(10*time.Second)); got != "" {
		t.Fatalf("not the next process with that number: %q", got)
	}
	if got := (*Record)(nil).CommandLineOf(300, t0); got != "" {
		t.Fatal("no record, no command")
	}
}
