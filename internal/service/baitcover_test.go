package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/logx"
	"github.com/vulnix0x4/a-better-antivirus/internal/recorder"
)

// Bait-cover (2026-12-10): while a bait has no guard (the search indexer
// holds it, a frozen reader's handle wouldn't close, the file server), the
// fast watch covers it: its folder is watched, and a read of it is handed
// to the bait judging at once, with the reader named from the event. When
// the guard is back, the bait leaves the watch. With the fast watch off,
// the log says the bait is on the slow path.

const baitDir = `\Device\HarddiskVolume3\Users\bob\Desktop`

// coverServer is a server whose fast watch runs on fake events; baitReads
// gets what onBait was handed.
func coverServer(t *testing.T, k *fakeFast) (*server, chan fastOpen, string) {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "service.log")
	s := &server{log: logx.New(logPath, false), rec: recorder.New(), said: map[string]time.Time{}}
	reads := make(chan fastOpen, 8)
	s.fast.start, s.fast.hand, s.fast.logf, s.fast.self = k.start, s.fastHeard, s.log.Printf, 777
	s.fast.onBait = func(path string, o fastOpen) {
		if path != o.nt {
			t.Errorf("handed %s for %s", path, o.nt)
		}
		reads <- o
	}
	t.Cleanup(s.fast.stop)
	return s, reads, logPath
}

func TestBaitWithNoGuardIsCoveredByTheFastWatch(t *testing.T) {
	k := &fakeFast{}
	s, reads, _ := coverServer(t, k)
	s.fast.sync(true, []string{fastDir})
	bait := baitDir + `\bank logins.txt`

	// The indexer holds the bait: its guard is down.
	if was, running := s.fast.cover(bait, []string{baitDir}, true); was || !running {
		t.Fatalf("cover: was %v, running %v", was, running)
	}
	if !s.fast.covers(bait) || !s.fast.covers(strings.ToUpper(bait)) {
		t.Fatal("not covered (any case)")
	}
	// A second program reads it: heard at once, named from the event.
	start := time.Now()
	k.send(fastCreate(5000, 1, bait))
	select {
	case o := <-reads:
		if o.pid != 5000 || o.nt != bait {
			t.Fatalf("handed %+v", o)
		}
		if took := time.Since(start); took > time.Second {
			t.Errorf("handed %v after the read", took)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the read of the bait with no guard wasn't handed on")
	}
	// Another file in the same folder is no bait: nothing.
	k.send(fastCreate(5000, 1, baitDir+`\notes.txt`))
	// The guard is back: the bait leaves the watch, and so does its folder.
	if was, _ := s.fast.cover(bait, []string{baitDir}, false); !was {
		t.Fatal("wasn't covered")
	}
	if s.fast.covers(bait) {
		t.Fatal("still covered with the guard back")
	}
	if _, ok := s.fast.match.Load().MatchString(bait); ok {
		t.Fatal("its folder is still watched")
	}
	if _, ok := s.fast.match.Load().MatchString(fastDir + `\Login Data`); !ok {
		t.Fatal("the stores' folder is no longer watched")
	}
	k.send(fastCreate(5001, 1, bait))
	select {
	case o := <-reads:
		t.Fatalf("handed after the guard was back: %+v", o)
	case <-time.After(200 * time.Millisecond):
	}
}

// With no store to watch, a bait with no guard starts the fast watch on its
// own, and when the guard is back it stops again.
func TestBaitCoverRunsTheFastWatchAlone(t *testing.T) {
	k := &fakeFast{}
	s, reads, _ := coverServer(t, k)
	s.fast.sync(true, nil)
	if s.fast.on() {
		t.Fatal("on with nothing to watch")
	}
	bait := baitDir + `\bank logins.txt`
	if _, running := s.fast.cover(bait, []string{baitDir}, true); !running {
		t.Fatal("not started for a bait with no guard")
	}
	k.send(fastCreate(5000, 1, bait))
	select {
	case <-reads:
	case <-time.After(3 * time.Second):
		t.Fatal("not handed")
	}
	s.fast.cover(bait, nil, false)
	if s.fast.on() {
		t.Fatal("still on with the guard back and no store")
	}
	// (the person's own switch off still wins)
	s.fast.sync(false, nil)
	if _, running := s.fast.cover(bait, []string{baitDir}, true); running {
		t.Fatal("started while switched off")
	}
}

// The service's side: the log says the bait is covered, and when the fast
// watch is off, that it's on the slow path, and why.
func TestBaitCoverIsSaid(t *testing.T) {
	k := &fakeFast{}
	s, _, logPath := coverServer(t, k)
	bait := `C:\Users\bob\Desktop\bank logins.txt`
	read := func() string { b, _ := os.ReadFile(logPath); return string(b) }

	s.fast.sync(false, []string{fastDir}) // switched off
	s.onUnguarded(bait, true)
	if !strings.Contains(read(), `bank logins.txt has no guard for now (something keeps it open), and the fast watch isn't on (it's switched off): until the guard is back, a read of it is heard through the Security log a second or two later, and one through a network share not at all`) {
		t.Fatalf("slow path not said:\n%s", read())
	}
	s.onUnguarded(bait, false)

	s.fast.sync(true, []string{fastDir})
	s.onUnguarded(bait, true)
	s.onUnguarded(bait, false)
	if l := read(); !strings.Contains(l, "bank logins.txt has no guard for now (something keeps it open): the fast watch covers it until the guard is back") || !strings.Contains(l, "bank logins.txt guarded again: the fast watch no longer covers it") {
		t.Fatalf("cover not said:\n%s", l)
	}
	if s.fast.covers(bait) {
		t.Fatal("still covered")
	}

	// Explorer keeping the bait open a moment after each look: said once in
	// a while, not every time; the cover itself still happens every time.
	count := func() (int, int) {
		l := read()
		return strings.Count(l, "bank logins.txt has no guard for now (something keeps it open): the fast watch covers it"),
			strings.Count(l, "bank logins.txt guarded again: the fast watch no longer covers it")
	}
	for range 5 {
		s.onUnguarded(bait, true)
		if !s.fast.covers(bait) {
			t.Fatal("not covered")
		}
		s.onUnguarded(bait, false)
	}
	if down, up := count(); down != 1 || up != 1 {
		t.Fatalf("said %d and %d times over 6 looks:\n%s", down, up, read())
	}
	// Later on, said again.
	s.mu.Lock()
	for k, at := range s.said {
		s.said[k] = at.Add(-coverSayEvery)
	}
	s.mu.Unlock()
	s.onUnguarded(bait, true)
	s.onUnguarded(bait, false)
	if down, up := count(); down != 2 || up != 2 {
		t.Fatalf("not said again later: %d and %d", down, up)
	}
}
