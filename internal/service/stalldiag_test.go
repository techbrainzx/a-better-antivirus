package service

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The 2026-12-10 line: 16 s by the steady clock, 10.5 s by the wall clock.
// A stall line says when the two disagree, and not when they agree.
func TestClockSay(t *testing.T) {
	from := time.Now()
	to := from.Add(16 * time.Second) // (both clocks 16 s on)
	if s := clockSay(from, to); s != "" {
		t.Fatalf("clocks that agree: %q", s)
	}
	// The wall clock set back 5.5 s meanwhile (a reading can't be made
	// with two clocks apart here: the numbers alone).
	s := clockSayFor(16*time.Second, 10500*time.Millisecond)
	if !strings.Contains(s, "wall clock moved 10.5 s") || !strings.Contains(s, "steady clock 16.0 s") {
		t.Fatalf("clocks 5.5 s apart: %q", s)
	}
}

// A garbage collection between two readings shows as a pause, and the
// counts are there.
func TestRuntimeSince(t *testing.T) {
	before := readRuntime()
	runtime.GC()
	after := readRuntime()
	s := after.since(before)
	for _, want := range []string{"garbage collection stopped the program for", "goroutines", "threads", "GOMAXPROCS"} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in %q", want, s)
		}
	}
	if s := after.since(after); !strings.Contains(s, "no pauses counted") {
		t.Errorf("nothing between two equal readings: %q", s)
	}
}

func TestBucketSay(t *testing.T) {
	if s := bucketSay(8, 16); s != "8s to 16s" {
		t.Fatal(s)
	}
	inf := 1.0
	for i := 0; i < 400; i++ {
		inf *= 10
	}
	if s := bucketSay(2, inf); s != "over 2s" {
		t.Fatal(s)
	}
}

// The dump has this very test's goroutine in it, and stays within its cap.
func TestWriteGoroutines(t *testing.T) {
	p := filepath.Join(t.TempDir(), "stall-goroutines.txt")
	n, err := writeGoroutines(p, "a test")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if len(b) != n || n > goroutineCap+1024 {
		t.Fatalf("wrote %d, file %d", n, len(b))
	}
	if !strings.Contains(string(b), "TestWriteGoroutines") || !strings.HasPrefix(string(b), "ABA service (pid ") {
		t.Fatalf("dump:\n%.500s", b)
	}
}
