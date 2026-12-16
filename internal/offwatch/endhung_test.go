package offwatch

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Final Windows run, line 19: a debugger held the service, the stop check's
// three tries to end it failed, and each was counted as a restart ("it was
// restarted three times within an hour, then left as it is"). A try that
// didn't end it is no restart; after as many tries as restarts it's left as
// it is and told so, in its own words. A real end still counts as a
// restart, under the same hourly limit.
func TestFailedEndIsNoRestart(t *testing.T) {
	dir := t.TempDir()
	file, tries := filepath.Join(dir, "hangs.json"), filepath.Join(dir, "hang-tries.json")
	now := at(2 * time.Hour)
	since := now.Add(-HungAfter - time.Minute)
	kills := 0
	held := func() error { kills++; return errors.New("its process didn't end (something holds it)") }
	for i := 1; i <= HangRestarts; i++ {
		svc, note, err := endHung(file, tries, since, now.Add(time.Duration(i)*2*time.Minute), held)
		want := Running
		if i == HangRestarts {
			want = Unended
		}
		if svc != want || err == nil || !strings.Contains(note, "didn't end") || strings.Contains(note, "restarted") {
			t.Fatalf("try %d: %v, err %v, %q", i, svc, err, note)
		}
	}
	if svc, note, _ := endHung(file, tries, since, now.Add(9*time.Minute), held); svc != Unended || kills != HangRestarts || strings.Contains(note, "restarted") {
		t.Fatalf("past the tries: %v, %d kills, %q", svc, kills, note)
	}
	if n := len(readHangs(file, now.Add(10*time.Minute))); n != 0 {
		t.Fatalf("%d restarts counted, none happened", n)
	}
	// Told, once, in its own words.
	w, beat := running(at(time.Hour))
	n := Now{At: now.Add(10 * time.Minute), Boot: boot1, Beat: beat, Sign: beat, CanTell: true}
	g := Check(w, n, Unended, true)
	if g == nil || g.How != HowStuck || !g.Unended {
		t.Fatalf("not told: %+v", g)
	}
	if again := Check(w, Now{At: n.At.Add(time.Minute), Boot: boot1, Beat: beat, Sign: beat, CanTell: true}, Unended, true); again != nil {
		t.Fatalf("told twice: %+v", again)
	}

	// Real ends: restarts, as before, at most HangRestarts an hour.
	file, tries = filepath.Join(dir, "hangs2.json"), filepath.Join(dir, "hang-tries2.json")
	ended := func() error { return nil }
	for i := 1; i <= HangRestarts; i++ {
		if svc, note, err := endHung(file, tries, since, now, ended); svc != Running || err != nil || !strings.Contains(note, "ended so that the system starts it again") {
			t.Fatalf("restart %d: %v, err %v, %q", i, svc, err, note)
		}
	}
	if len(readHangs(file, now)) != HangRestarts {
		t.Fatal("restarts not counted")
	}
	if svc, note, _ := endHung(file, tries, since, now.Add(time.Minute), ended); svc != Hung || !strings.Contains(note, "restarted 3 times this hour already") {
		t.Fatalf("past the limit: %v, %q", svc, note)
	}
}
