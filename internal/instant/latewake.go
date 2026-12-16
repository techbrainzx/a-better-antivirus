package instant

// "The guard woke late" (Windows' guard, instant_windows.go; kept apart,
// with no Windows calls, so its test runs anywhere).
//
// The guard's look at who's paused takes a thread as a candidate for this
// bait's opener when its wait began within 3 ticks of the moment the guard
// looked (tick0), and also when it began 4 to lookBack ticks (about 60 to
// 500 ms) before that, after the guard was armed, and is still the same
// wait (findStuck's late list): the guard may have woken late. Who wakes
// when the guard lets go decides. When that is a thread from the late list,
// the guard did wake late: a busy or briefly stalled service, or computer
// (the oplock broke, and the guard's goroutine got to run 60 ms or more
// later). The line says how late, who was waiting since then, how the
// oplock request ended (0: an open broke it), and who the opener was.
//
// The late list alone is no proof of an opener: any thread on the computer
// that began a kernel wait of that kind in that half second (a slow read,
// say) is on it. So when nobody was paused at the moment the guard looked
// and nobody from the late list woke, the line says no opener was named
// (test 2026-12-10: nine such lines for five browser stores with nothing of
// the test's opening them, right after the VM was paused).

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// tickLen is the length of one tick of the clock WaitTime counts in.
const tickLen = 15625 * time.Microsecond

// lateBy is how long before tick0 the earliest of late began its wait: how
// late the guard woke after the open (to within a tick).
func lateBy(tick0 uint32, late []Thread) time.Duration {
	var most int32
	for _, t := range late {
		if d := int32(tick0 - t.WaitTime); d > most {
			most = d
		}
	}
	return time.Duration(most) * tickLen
}

// lateWakeLine is the log line for a guard that woke late. late is the
// threads in a wait that began before the guard woke; names gives a
// program's file for a pid ("" unknown); status is how the oplock request
// ended (0: an open broke it); opener is who woke, alone, when the guard
// let go (0: nobody did, or several at once).
func lateWakeLine(path string, tick0 uint32, late []Thread, names func(uint32) string, status uint32, opener uint32) string {
	name := func(pid uint32) string {
		n := names(pid)
		if n == "" {
			n = "?"
		}
		return fmt.Sprintf("pid %d %s", pid, n)
	}
	var who []string
	pids := stuckPIDs(late)
	sort.Slice(pids, func(i, j int) bool { return pids[i] < pids[j] })
	for _, pid := range pids {
		who = append(who, name(pid))
	}
	how := "an open broke its oplock"
	if status != 0 {
		how = fmt.Sprintf("its oplock request ended with status 0x%08x, not by an open", status)
	}
	threads := "threads"
	if len(late) == 1 {
		threads = "thread"
	}
	said := "none of them woke alone when the guard let go: no opener named (the event log has any read)"
	if opener != 0 {
		said = "its opener: " + name(opener) + ", which woke when the guard let go"
	}
	return fmt.Sprintf("instant: %s: the guard woke late, about %d ms after the open; looking back to the open (%d %s waiting since then: %s); %s; %s",
		path, lateBy(tick0, late).Milliseconds(), len(late), threads, strings.Join(who, ", "), how, said)
}

// stuckPIDs is the processes of stuck's threads, each once, in order.
func stuckPIDs(stuck []Thread) []uint32 {
	seen := map[uint32]bool{}
	var out []uint32
	for _, t := range stuck {
		if !seen[t.PID] {
			seen[t.PID] = true
			out = append(out, t.PID)
		}
	}
	return out
}
