package recorder

import (
	"testing"
	"time"
)

func TestLapsesOutOfOrder(t *testing.T) {
	r := newRec(t)
	r.Lost(t0.Add(time.Minute), t0.Add(2*time.Minute), "gap")
	r.Lost(t0, t0.Add(time.Second), "gap")
	r.Lost(t0.Add(-time.Second), t0, "gap")
	got := r.Query(Query{From: t0.Add(-time.Second), To: t0.Add(2 * time.Minute)}).Lapses
	if len(got) != 2 || !got[0].From.Equal(t0.Add(-time.Second)) || !got[0].To.Equal(t0.Add(time.Second)) {
		t.Fatalf("lost or overstated gap: %+v", got)
	}
}

func TestHelperPredatesParent(t *testing.T) {
	r := newRec(t)
	r.NoteStore("chrome", Open{At: t0.Add(time.Second), Start: t0.Add(-time.Minute), PID: 2, PPID: 1, Path: "x"})
	if got := r.Query(Query{Members: []Member{{PID: 1, Start: t0}}, From: t0, To: t0.Add(time.Minute)}); len(got.Reads) != 0 {
		t.Fatalf("attributed to a later parent: %+v", got)
	}
}

func TestReusedPIDCountIncludesOnlyCertainReads(t *testing.T) {
	r := newRec(t)
	for _, at := range []time.Time{t0.Add(-time.Minute), t0.Add(time.Second)} {
		r.NoteStore("chrome", Open{PID: 1, At: at, Path: "x"})
	}
	got := r.Query(Query{Members: []Member{{PID: 1, Start: t0}}, From: t0, To: t0.Add(time.Minute)})
	if len(got.Reads) != 1 || got.Reads[0].Count != 1 {
		t.Fatalf("wrong count: %+v", got)
	}
}

func TestOpensAfterQueryAreExcluded(t *testing.T) {
	r := newRec(t)
	for _, at := range []time.Time{t0.Add(time.Second), t0.Add(time.Minute)} {
		r.NoteStore("chrome", Open{PID: 1, Start: t0, At: at, Path: "x"})
	}
	got := r.Query(Query{Members: []Member{{PID: 1, Start: t0}}, From: t0, To: t0.Add(2 * time.Second)})
	if len(got.Reads) != 1 || got.Reads[0].Count != 1 || !got.Reads[0].Last.Equal(t0.Add(time.Second)) {
		t.Fatalf("included a later open: %+v", got)
	}
	if got := r.OpenedSince(t0); len(got) != 1 || got[0].Count != 2 {
		t.Fatalf("query changed the record: %+v", got)
	}
}
