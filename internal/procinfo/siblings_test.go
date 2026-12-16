package procinfo

import (
	"reflect"
	"testing"
)

// The test case (SilentCryptoPoolClient, 2026-11-30): repository.exe (pid 1132)
// hollowed out two conhost.exe, a watchdog (1856) and the miner (2928) a
// second later, then exited. The miner was caught; the watchdog is its
// sibling and nothing else ties them together.
func TestSiblingsOfAnOrphanAreWhatItsParentStartedAroundIt(t *testing.T) {
	const sec = 10_000_000 // FILETIME units
	snap := map[uint32]Entry{
		4:    {PID: 4, PPID: 0, CreateTime: 1},
		900:  {PID: 900, PPID: 4, CreateTime: 100 * sec},             // explorer
		1856: {PID: 1856, PPID: 1132, CreateTime: 1000 * sec},        // the watchdog
		2928: {PID: 2928, PPID: 1132, CreateTime: 1001 * sec},        // the miner (caught)
		3000: {PID: 3000, PPID: 1132, CreateTime: 5000 * sec},        // much later: a new owner of pid 1132 started it
		3100: {PID: 3100, PPID: 900, CreateTime: 1001 * sec},         // same moment, other parent
		3200: {PID: 3200, PPID: 1132, CreateTime: 0},                 // no creation time: can't tell
		3300: {PID: 3300, PPID: 2928, CreateTime: 1002 * sec},        // the miner's own child: not a sibling
		3400: {PID: 3400, PPID: 1132, CreateTime: 1001*sec - 50*sec}, // 50 s before: inside a minute
	}
	got := siblingsIn(snap, 2928, 60*sec)
	if want := []uint32{1856, 3400}; !reflect.DeepEqual(got, want) {
		t.Fatalf("siblings of the miner: got %v, want %v", got, want)
	}

	// While the parent runs, it's found (and frozen with all it started)
	// by the ancestor walk instead.
	snap[1132] = Entry{PID: 1132, PPID: 900, CreateTime: 999 * sec}
	if got := siblingsIn(snap, 2928, 60*sec); got != nil {
		t.Errorf("parent alive: want none, got %v", got)
	}
	// A process that took over the parent's PID later doesn't count as it.
	snap[1132] = Entry{PID: 1132, PPID: 900, CreateTime: 4000 * sec}
	if got := siblingsIn(snap, 2928, 60*sec); !reflect.DeepEqual(got, []uint32{1856, 3400}) {
		t.Errorf("parent's PID reused: got %v", got)
	}
	// No creation time for pid itself: nothing.
	if got := siblingsIn(snap, 3200, 60*sec); got != nil {
		t.Errorf("no creation time: want none, got %v", got)
	}
	if got := siblingsIn(snap, 77, 60*sec); got != nil {
		t.Errorf("unknown pid: want none, got %v", got)
	}
}
