package eswatch

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// A stream whose numbering skips is counted, logged and handed on; a new
// eslogger counting from its start again, numbers going back, a line too big
// to read and an older eslogger without numbers are never a skip.
func TestDroppedEvents(t *testing.T) {
	line := func(n uint64, at string) string {
		return fmt.Sprintf(`{"global_seq_num":%d,"event_type":11,"time":"%s","process":{"executable":{"path":"/bin/zsh"},"args":["\"global_seq_num\":99"]},"event":{"fork":{}}}`, n, at)
	}
	w := New()
	var logs []string
	w.Logf = func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }
	type gap struct {
		n     uint64
		since time.Time
	}
	var gaps []gap
	w.OnGap = func(n uint64, since time.Time) { gaps = append(gaps, gap{n, since}) }
	feed := func(c *child, lines ...string) {
		w.readFrom(c, strings.NewReader(strings.Join(lines, "\n")+"\n"))
	}
	feed(nil, line(10, "2026-12-10T18:00:00Z"), line(11, "2026-12-10T18:00:01Z"), line(14, "2026-12-10T18:00:02Z"), line(15, "2026-12-10T18:00:03Z"))
	if w.Dropped.Load() != 2 || w.Gaps.Load() != 1 || len(gaps) != 1 || gaps[0].n != 2 {
		t.Fatalf("dropped %d in %d gaps, told %+v", w.Dropped.Load(), w.Gaps.Load(), gaps)
	}
	want := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC) // (the skip's line, less a moment more than the wait)
	if d := gaps[0].since.Sub(want); d > time.Second || d < -time.Second {
		t.Fatalf("since %v, want about %v", gaps[0].since, want)
	}
	if len(logs) != 1 || logs[0] != "macOS dropped 2 event(s); what ran in that moment may be unseen" {
		t.Fatalf("logs %q", logs)
	}
	// The same reader: numbers going back, a line without a number.
	feed(nil, line(3, "2026-12-10T18:00:04Z"), `{"event_type":11}`, line(4, "2026-12-10T18:00:05Z"))
	// A new eslogger (a restart, a swap) counts from its own start.
	c := &child{}
	feed(c, line(1, "2026-12-10T18:00:06Z"), line(2, "2026-12-10T18:00:07Z"))
	// A line too big to read loses its number: never a skip.
	feed(c, line(3, "2026-12-10T18:00:08Z"), `{"global_seq_num":4,"x":"`+strings.Repeat("a", 5<<20)+`"}`, line(5, "2026-12-10T18:00:09Z"))
	if w.Dropped.Load() != 2 || w.Gaps.Load() != 1 {
		t.Fatalf("after restarts: dropped %d in %d gaps", w.Dropped.Load(), w.Gaps.Load())
	}
	// A real skip in the new one counts; within 10 s of the last line logged,
	// it's told with the next one.
	feed(c, line(9, "2026-12-10T18:00:10Z"))
	if w.Dropped.Load() != 5 || len(gaps) != 2 || gaps[1].n != 3 {
		t.Fatalf("new one's skip: dropped %d, told %+v", w.Dropped.Load(), gaps)
	}
	if n, last := w.DroppedSince(); n != 5 || last.IsZero() {
		t.Fatalf("DroppedSince = %d, %v", n, last)
	}
	if len(logs) != 1 {
		t.Fatalf("logged within 10 s: %q", logs)
	}
	w.gapTold = w.gapTold.Add(-time.Minute)
	feed(c, line(11, "2026-12-10T18:00:11Z"))
	if len(logs) != 2 || logs[1] != "macOS dropped 4 event(s); what ran in that moment may be unseen" {
		t.Fatalf("logs %q", logs)
	}
}

func TestGlobalSeq(t *testing.T) {
	for in, want := range map[string]uint64{`{"global_seq_num":3,"event_type":11}`: 3, `{"a":1,"global_seq_num":123456789}`: 123456789} {
		if n, ok := globalSeq([]byte(in)); !ok || n != want {
			t.Fatalf("%s: %d %v", in, n, ok)
		}
	}
	for _, in := range []string{`{"seq_num":3}`, `{"global_seq_num":"x"}`, `{"path":"\"global_seq_num\":7"}`} {
		if n, ok := globalSeq([]byte(in)); ok {
			t.Fatalf("%s: read %d", in, n)
		}
	}
}
