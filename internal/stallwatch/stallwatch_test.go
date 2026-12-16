package stallwatch

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"
)

// A heartbeat that stops makes the watch write down a stall (looking at
// this process, standing in for the service) while it lasts, and say when
// the heartbeat came back; the record before it is kept as old.
func TestWatchWritesAStall(t *testing.T) {
	dir := t.TempDir()
	file, old := filepath.Join(dir, "stall-watch.txt"), filepath.Join(dir, "stall-watch.old.txt")
	os.WriteFile(file, []byte("the stall before\n"), 0o600)
	r, w := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- Run(r, nil, uint32(os.Getpid()), file, old) }()
	w.Write([]byte{1})
	time.Sleep(Beat + Late + 2*every + tick) // no heartbeat: a stall
	w.Write([]byte{1})                       // back
	time.Sleep(2 * tick)
	w.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	for _, want := range []string{"sent no heartbeat for", "This watch itself ran on time", "--- ", "service:", "machine:", "heartbeat came back"} {
		if !strings.Contains(got, want) {
			t.Errorf("the record has no %q:\n%s", want, got)
		}
	}
	t.Logf("%s", got)
	if b, _ := os.ReadFile(old); string(b) != "the stall before\n" {
		t.Errorf("the record before wasn't kept: %q", b)
	}
}

// Steady heartbeats write nothing.
func TestWatchQuietWhileBeating(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		file := filepath.Join(dir, "stall-watch.txt")
		r, w := io.Pipe()
		done := make(chan error, 1)
		go func() { done <- Run(r, nil, uint32(os.Getpid()), file, file+".old") }()
		for i := 0; i < 4; i++ {
			if _, err := w.Write([]byte{1}); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			time.Sleep(Beat)
		}
		w.Close()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(file); err == nil {
			t.Fatal("a record was written while the heartbeat came on time")
		}
	})
}

func TestCappedCuts(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "x"))
	if err != nil {
		t.Fatal(err)
	}
	c := &capped{w: f, max: 10}
	c.Write([]byte("12345"))
	c.Write([]byte("1234567890"))
	c.Write([]byte("more"))
	f.Close()
	b, _ := os.ReadFile(f.Name())
	if !strings.HasPrefix(string(b), "12345\n[cut") {
		t.Fatalf("%q", b)
	}
}

func TestLateLine(t *testing.T) {
	d, ok := ParseLate(LateLine(15 * time.Second))
	if !ok || d != 15*time.Second {
		t.Fatal(d, ok)
	}
	if _, ok := ParseLate("something else"); ok {
		t.Fatal("parsed a line that isn't one")
	}
}

func TestHeartbeatReadFailure(t *testing.T) {
	failure := errors.New("read failed")
	if err := Run(iotest.ErrReader(failure), nil, 0, "", ""); !errors.Is(err, failure) {
		t.Fatalf("reader failure counted as a clean stop: %v", err)
	}
}
