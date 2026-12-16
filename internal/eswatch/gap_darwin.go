package eswatch

import (
	"bytes"
	"encoding/json"
	"time"
)

// Events macOS dropped.
//
// Endpoint Security numbers every message it hands a client (eslogger) in
// order: global_seq_num. When the client falls behind, macOS drops messages
// rather than wait, and the numbers skip. A dropped exec leaves a process
// named by the program it was forked from (a program run from a shell would
// be the shell), so a skip is counted, logged, and handed to OnGap: what
// started in that moment may be unseen.
//
// Each eslogger counts from its own start: a new one (a restart, a swap) is
// never a skip, nor is a line too big to read (its number is lost with it).

// seqState is where one eslogger's numbers stand.
type seqState struct {
	last  uint64
	known bool
	got   time.Time // when the line with last came
}

var globalSeqKey = []byte(`"global_seq_num":`)

// globalSeq reads a line's global_seq_num, false if it has none (an older
// macOS's eslogger). The key can't come from inside a string: a quote in
// a path or argument is written \".
func globalSeq(line []byte) (uint64, bool) {
	i := bytes.Index(line, globalSeqKey)
	if i < 0 {
		return 0, false
	}
	var n uint64
	j := i + len(globalSeqKey)
	start := j
	for ; j < len(line) && line[j] >= '0' && line[j] <= '9'; j++ {
		n = n*10 + uint64(line[j]-'0')
	}
	return n, j > start
}

// lost: the line being read was too big and skipped, its number with it.
func (st *seqState) lost() { st.known = false }

// seq checks one line's number against the last one from the same
// eslogger, and tells of a skip.
func (w *Watcher) seq(st *seqState, line []byte, got time.Time) {
	n, ok := globalSeq(line)
	if !ok {
		return
	}
	last, known, prevGot := st.last, st.known, st.got
	st.last, st.known, st.got = n, true, got
	if !known || n <= last+1 {
		return // (the first one heard, or numbers that went back: never a skip)
	}
	dropped := n - last - 1
	w.Gaps.Add(1)
	w.Dropped.Add(dropped)
	w.mu.Lock()
	w.lastGap = got
	// (One line per skip, but under a long overload at most one each 10 s,
	// with all it dropped since the last one.)
	w.gapUntold += dropped
	tell := got.Sub(w.gapTold) >= 10*time.Second
	if tell {
		dropped, w.gapUntold, w.gapTold = w.gapUntold, 0, got
	}
	w.mu.Unlock()
	// What was dropped happened between the line before and this one; on
	// the system's clock (process start times), this line's time less the
	// wait between the two, and a moment more.
	since := got.Add(-time.Duration(w.lag.Load()))
	var e struct {
		Time string `json:"time"`
	}
	if json.Unmarshal(line, &e) == nil {
		if at, err := time.Parse(time.RFC3339Nano, e.Time); err == nil {
			since = at
		}
	}
	since = since.Add(-got.Sub(prevGot) - 2*time.Second)
	if tell {
		w.logf("macOS dropped %d event(s); what ran in that moment may be unseen", dropped)
	}
	if w.OnGap != nil {
		w.OnGap(n-last-1, since)
	}
}

// DroppedSince reports how many events macOS dropped since eslogger was
// first started (see seq), and when the last skip was (zero: none).
func (w *Watcher) DroppedSince() (n uint64, last time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.Dropped.Load(), w.lastGap
}

// swapLost: a swap stopped the old eslogger before it had reported
// everything (see swap), about lost of events up to began. Nothing numbers
// what was missed, but it is a gap all the same: counted (MissedSince) and
// handed to OnGap (dropped 0), so what started in it is looked at again, as
// after a skip, from about lost before began. With no measure of it, the
// lag eslogger was last seen at stands in.
func (w *Watcher) swapLost(began time.Time, lost time.Duration) {
	span := lost
	if span == 0 {
		span = time.Duration(w.lag.Load()) // (not measured: as far behind as it was last seen)
	}
	w.MissedSwaps.Add(1)
	w.Missed.Add(int64(lost))
	w.mu.Lock()
	w.lastMiss = began
	w.mu.Unlock()
	if w.OnGap != nil {
		w.OnGap(0, began.Add(-span-2*time.Second))
	}
}

// MissedSince reports how many swaps of eslogger missed events since it was
// first started, about how much time of events they missed in all, and when
// the last was (zero: none).
func (w *Watcher) MissedSince() (swaps uint64, lost time.Duration, last time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.MissedSwaps.Load(), time.Duration(w.Missed.Load()), w.lastMiss
}
