package netguard

import (
	"path/filepath"
	"testing"
)

// The service's check cuts off whatever runs a program that is cut off. Run
// with a record read before `aba release` took the program off it, it cut the
// just-released process off again, and nothing moved it back (seen on Fedora
// in the end-to-end test: "after aba release it's still in the cut-off
// group"). It now reads the record under the lock, as it is at that moment.
func TestReleasedProgramIsNotCutOffAgain(t *testing.T) {
	dir := t.TempDir()
	oldRec, oldLock := recordFile, lockFile
	oldRun, oldCut, oldFrozen, oldDis := runningOf, isCutOff, isFrozen, disconnect
	t.Cleanup(func() {
		recordFile, lockFile = oldRec, oldLock
		runningOf, isCutOff, isFrozen, disconnect = oldRun, oldCut, oldFrozen, oldDis
	})
	recordFile = func() string { return filepath.Join(dir, "network.json") }
	lockFile = func() string { return filepath.Join(dir, "run", "network.lock") }
	const game = "/home/someone/Downloads/net-game"
	runningOf = func(r *record) []uint32 {
		if r.has(game) {
			return []uint32{4242}
		}
		return nil
	}
	isCutOff = func(uint32) bool { return false }
	isFrozen = func(uint32) bool { return false }
	var cut []uint32
	disconnect = func(pid uint32) error { cut = append(cut, pid); return nil }
	g := &Guard{logf: t.Logf}

	// Cut off: its process outside the group is cut off.
	if err := save(&record{Programs: []program{{Path: game}}}); err != nil {
		t.Fatal(err)
	}
	g.cutRunning()
	if len(cut) != 1 || cut[0] != 4242 {
		t.Fatalf("a process of a program that is cut off should be cut off, got %v", cut)
	}

	// Released while the check had already read the record: it isn't cut off again.
	cut = nil
	if err := save(&record{}); err != nil {
		t.Fatal(err)
	}
	g.cutRunning()
	if len(cut) != 0 {
		t.Fatalf("a released program's process was cut off again: %v", cut)
	}
}
