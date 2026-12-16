package baits

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Round 4: a bait's Finder "Date Added" goes with its other times, never
// the moment ABA planted it.
func TestDateAddedSetWithTheTimes(t *testing.T) {
	p := filepath.Join(t.TempDir(), "Login Data")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := dateAdded(p); !ok {
		t.Skip("this file system keeps no Date Added")
	}
	created := time.Now().Add(-200 * 24 * time.Hour).Truncate(time.Second)
	setTimes(p, created, created.Add(time.Hour), created.Add(2*time.Hour))
	got, ok := dateAdded(p)
	if !ok || got.Sub(created).Abs() > time.Second {
		t.Fatalf("Date Added %v, want %v", got, created)
	}
}
