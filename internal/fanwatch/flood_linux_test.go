package fanwatch

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// A stand-in opening every file it's given at the same moment, one thread
// each (what a program going through the baits as fast as it can does).
func init() {
	list := os.Getenv("ABA_FANWATCH_OPENER")
	if list == "" {
		return
	}
	var wg sync.WaitGroup
	for _, p := range strings.Split(list, "\n") {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if f, err := os.Open(p); err == nil {
				f.Close()
			}
		}()
	}
	wg.Wait()
	os.Exit(0)
}

// A program opening a hundred baits at once: every open reaches the judge
// (decided while held, judged after the fact, or reported with the rest of
// its process's), none is let go unsaid, and the process is reported as a
// flood.
func TestEveryOpenOfAFloodReachesTheJudge(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	w, err := New()
	if err != nil {
		t.Skip(err)
	}
	if err := w.HoldErr(); err != nil {
		t.Skipf("no held opens here: %v", err)
	}
	dir := t.TempDir()
	var files []string
	for i := 0; i < 120; i++ {
		p := filepath.Join(dir, fmt.Sprintf("bait-%03d.txt", i))
		os.WriteFile(p, []byte("x"), 0o644)
		files = append(files, p)
	}
	if errs := w.Sync(files); len(errs) > 0 {
		t.Fatal(errs)
	}
	var mu sync.Mutex
	opens, flood := 0, false
	seen := map[string]bool{}
	w.OnOpen = func(ev Event) bool {
		mu.Lock()
		if ev.Opens > 0 {
			opens += ev.Opens
			for _, b := range ev.Baits {
				seen[b] = true
			}
		} else {
			opens++
			seen[ev.Path] = true
		}
		flood = flood || ev.Flood
		mu.Unlock()
		time.Sleep(300 * time.Millisecond) // a slow decision: the wave piles up
		return false
	}
	go w.Run()
	defer w.Close()

	self, _ := os.Executable()
	cmd := exec.Command(self, "-test.run=^$")
	cmd.Env = append(os.Environ(), "ABA_FANWATCH_OPENER="+strings.Join(files, "\n"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := opens
		mu.Unlock()
		if n >= len(files) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if opens != len(files) {
		t.Errorf("the judge heard of %d of %d opens", opens, len(files))
	}
	if !flood {
		t.Error("a program with 120 bait opens under way at once wasn't reported as a flood")
	}
	if len(seen) < perPID+perPIDLate+1 {
		t.Errorf("only %d baits named", len(seen))
	}
}
