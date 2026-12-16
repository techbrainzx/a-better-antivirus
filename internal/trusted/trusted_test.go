package trusted

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

var day0 = time.Date(2026, 12, 15, 10, 0, 0, 0, time.Local)

// (a) A scanner going through many baits is one entry per program, reason
// and day, with the count, at most MaxBaits bait names and "N more".
func TestTouchesFoldPerProgramReasonAndDay(t *testing.T) {
	l := New(day0)
	def := `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1-0\MsMpEng.exe`
	for i := 0; i < 100; i++ {
		l.Add(day0.Add(time.Duration(i)*time.Second), def, WhySystem, "built-in: antivirus / search indexer", fmt.Sprintf("bait-%d", i%30))
	}
	l.Add(day0.Add(time.Minute), strings.ToUpper(def), WhySystem, "", "bait-0") // (the same file, another case)
	l.Add(day0.Add(time.Hour), def, WhyRule, "matches your ignore rule", "bait-1")
	l.Add(day0.AddDate(0, 0, 1), def, WhySystem, "", "bait-2")
	if len(l.Entries) != 3 {
		t.Fatalf("%d entries, want 3 (program+reason+day): %+v", len(l.Entries), l.Entries)
	}
	e := l.Entries[0]
	if e.Program != "MsMpEng.exe" || e.Path != def || e.Why != WhySystem || e.Count != 101 || e.Date != "2026-12-15" {
		t.Fatalf("folded entry: %+v", e)
	}
	if len(e.Baits) != MaxBaits || e.More != 10 {
		t.Fatalf("baits %d (+%d more), want %d (+10)", len(e.Baits), e.More, MaxBaits)
	}
	if !e.First.Equal(day0) || !e.Last.Equal(day0.Add(99*time.Second)) {
		t.Fatalf("first %v last %v", e.First, e.Last)
	}
	if l.Entries[1].Why != WhyRule || l.Entries[1].Count != 1 || l.Entries[2].Date != "2026-12-16" {
		t.Fatalf("the other entries: %+v", l.Entries[1:])
	}
	// Recent: newest first, within the days asked for
	if r := l.Recent(1, day0.AddDate(0, 0, 1)); len(r) != 1 || r[0].Date != "2026-12-16" {
		t.Fatalf("recent 1 day: %+v", r)
	}
	if r := l.Recent(30, day0.AddDate(0, 0, 1)); len(r) != 3 || r[0].Date != "2026-12-16" || r[1].Why != WhyRule {
		t.Fatalf("recent 30 days, newest first: %+v", r)
	}
}

// (c) The caps hold: days (Keep), entries (MaxEntries, the oldest go
// first), field lengths and the file's size.
func TestCapsHold(t *testing.T) {
	l := New(day0)
	l.Add(day0.AddDate(0, 0, -(Keep+3)), "/usr/bin/old", WhySystem, "", "b")
	l.Add(day0.AddDate(0, 0, -(Keep-1)), "/usr/bin/kept", WhySystem, "", "b")
	l.tidy(day0)
	if len(l.Entries) != 1 || l.Entries[0].Program != "kept" {
		t.Fatalf("days: %+v", l.Entries)
	}
	l = New(day0)
	for i := 0; i < MaxEntries+50; i++ {
		l.Add(day0.Add(time.Duration(i)*time.Second), fmt.Sprintf("/opt/p%04d", i), WhyOther, "", "b")
	}
	if len(l.Entries) != MaxEntries || l.Entries[0].Program != "p0050" {
		t.Fatalf("entries: %d, first %s", len(l.Entries), l.Entries[0].Program)
	}
	// every field at its longest: still under maxFile, and fields cut
	long := strings.Repeat("ж", 5000)
	l = New(day0)
	for i := 0; i < MaxEntries; i++ {
		for b := 0; b < MaxBaits+5; b++ {
			l.Add(day0, fmt.Sprintf("/%d/%s", i, long), WhyOther, long, fmt.Sprintf("%d%s", b, long))
		}
	}
	if n := len([]rune(l.Entries[0].Path)); n > maxPath {
		t.Fatalf("path not cut: %d", n)
	}
	b, err := l.encode()
	if err != nil || len(b) > maxFile {
		t.Fatalf("encoded %d bytes (max %d): %v", len(b), maxFile, err)
	}
	// a file past maxFile isn't ABA's: refused when read, and Open starts again
	path := filepath.Join(t.TempDir(), "trusted-touches.json")
	if err := os.WriteFile(path, make([]byte, maxFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("an oversized file was read")
	}
	var said []string
	r := Open(path, day0, func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) })
	if len(r.Snapshot().Entries) != 0 || len(said) != 1 {
		t.Fatalf("an oversized file: %v", said)
	}
}

// (d) A touch is noted in memory only: no file is written until Flush, and
// a Flush stuck on a slow disk never holds up a touch. The file is the
// owner's only.
func TestNoteNeverWritesOrWaits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data", "trusted-touches.json")
	r := Open(path, time.Now(), nil)
	for i := 0; i < 1000; i++ {
		r.Note(time.Now(), "/usr/libexec/tracker-miner-fs-3", WhySystem, "", fmt.Sprintf("b%d", i))
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a touch wrote the file: %v", err)
	}
	r.Flush()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %v, want 0600", fi.Mode().Perm())
	}
	l, err := Load(path)
	if err != nil || len(l.Entries) != 1 || l.Entries[0].Count != 1000 {
		t.Fatalf("written: %+v %v", l, err)
	}

	in, release := make(chan struct{}), make(chan struct{})
	old := write
	write = func(p string, b []byte) error { close(in); <-release; return old(p, b) }
	defer func() { write = old }()
	r.Note(time.Now(), "/usr/bin/baloo_file", WhySystem, "", "x")
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); r.Flush() }()
	<-in
	noted := make(chan struct{})
	go func() { r.Note(time.Now(), "/usr/bin/baloo_file", WhySystem, "", "y"); close(noted) }()
	select {
	case <-noted:
	case <-time.After(2 * time.Second):
		t.Fatal("a touch waited for the file to be written")
	}
	close(release)
	wg.Wait()
}

// A failed write is said once, kept, and tried again.
func TestFailedWriteIsSaidOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trusted-touches.json")
	var said int
	r := Open(path, time.Now(), func(string, ...any) { said++ })
	old := write
	write = func(string, []byte) error { return errors.New("disk full") }
	r.Note(time.Now(), "/x", WhyOther, "", "b")
	r.Flush()
	r.Note(time.Now(), "/x", WhyOther, "", "b")
	r.Flush()
	write = old
	if said != 1 {
		t.Fatalf("said %d times", said)
	}
	r.Flush()
	if l, err := Load(path); err != nil || len(l.Entries) != 1 || l.Entries[0].Count != 2 {
		t.Fatalf("after the disk came back: %+v %v", l, err)
	}
}
