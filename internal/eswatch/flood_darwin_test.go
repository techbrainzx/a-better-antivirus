package eswatch

import (
	"fmt"
	"strings"
	"testing"
)

// Security review 2026-12-14, U02: the program behind most of eslogger's
// lines in a flood is named; ordinary traffic names nobody.
func TestFlooderIsNamed(t *testing.T) {
	line := func(n int, pid int) string {
		return fmt.Sprintf(`{"global_seq_num":%d,"event_type":10,"time":"2026-12-14T03:00:00Z","process":{"audit_token":{"pid":%d},"executable":{"path":"/tmp/x"}},"event":{"open":{}}}`, n, pid)
	}
	feed := func(w *Watcher, from, n int, pid func(i int) int) {
		var b strings.Builder
		for i := 0; i < n; i++ {
			b.WriteString(line(from+i, pid(i)))
			b.WriteByte('\n')
		}
		w.readFrom(nil, strings.NewReader(b.String()))
	}
	// Ordinary: many programs, none behind most of it.
	w := New()
	feed(w, 1, 400_000, func(i int) int { return 100 + i%7 })
	if pid, _ := w.Flooder(); pid != 0 {
		t.Fatalf("ordinary traffic named pid %d", pid)
	}
	// A flood: one program behind nine lines in ten.
	w = New()
	feed(w, 1, 400_000, func(i int) int {
		if i%10 == 0 {
			return 100 + i%7
		}
		return 6666
	})
	if pid, n := w.Flooder(); pid != 6666 || n < floodLines*tallyEvery {
		t.Fatalf("flood: named pid %d (%d events)", pid, n)
	}
	// Too few lines to be a flood, whoever makes them.
	w = New()
	feed(w, 1, 10_000, func(int) int { return 6666 })
	if pid, _ := w.Flooder(); pid != 0 {
		t.Fatalf("a quiet program named: pid %d", pid)
	}
}

// Round 2: a flood split over three processes names no single flooder, but
// hands every producer on (the engine groups them by what started them).
func TestSplitFloodHandsOnEveryProducer(t *testing.T) {
	w := New()
	var b strings.Builder
	for i := 0; i < 400_000; i++ {
		fmt.Fprintf(&b, `{"global_seq_num":%d,"event_type":10,"time":"2026-12-14T03:00:00Z","process":{"audit_token":{"pid":%d},"executable":{"path":"/tmp/x"}},"event":{"open":{}}}`+"\n", i+1, 7001+i%3)
	}
	w.readFrom(nil, strings.NewReader(b.String()))
	if pid, _ := w.Flooder(); pid != 0 {
		t.Fatalf("no single flooder, yet pid %d", pid)
	}
	p := w.Producers()
	if len(p) != 3 {
		t.Fatalf("producers: %v", p)
	}
	for _, x := range p {
		if x.PID < 7001 || x.PID > 7003 || x.Events == 0 || x.Image != "/tmp/x" {
			t.Fatalf("producer %+v", x)
		}
	}
	if New().Producers() != nil {
		t.Fatal("no lines: not a flood")
	}
}
