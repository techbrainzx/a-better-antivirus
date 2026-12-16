package netrec

import (
	"encoding/binary"
	"slices"
	"testing"
)

// msg makes one process connector datagram: what, then the event's words.
func msg(what uint32, ts uint64, words ...uint32) []byte {
	le := binary.LittleEndian
	n := nlmsgHdrLen + cnMsgLen + 16 + 4*len(words)
	if n < nlmsgHdrLen+cnMsgLen+32 {
		n = nlmsgHdrLen + cnMsgLen + 32
	}
	n = (n + 3) &^ 3
	b := make([]byte, n)
	le.PutUint32(b[0:], uint32(n))
	d := b[nlmsgHdrLen:]
	le.PutUint32(d[0:], cnIdxProc)
	le.PutUint32(d[4:], cnValProc)
	ev := d[cnMsgLen:]
	le.PutUint32(ev[0:], what)
	le.PutUint64(ev[8:], ts)
	for i, w := range words {
		le.PutUint32(ev[16+4*i:], w)
	}
	return b
}

func TestProcEvents(t *testing.T) {
	var b []byte
	b = append(b, msg(procEventFork, 5, 100, 100, 200, 200)...)        // a process
	b = append(b, msg(procEventFork, 6, 200, 200, 201, 200)...)        // a thread of it
	b = append(b, msg(procEventExec, 7, 200, 200)...)                  // it runs a program
	b = append(b, msg(procEventExec, 7, 0, 0)...)                      // (nothing)
	b = append(b, msg(procEventExit, 8, 201, 200, 0, 0, 200, 200)...)  // the thread ends
	b = append(b, msg(procEventExit, 9, 200, 200, 0, 17, 100, 100)...) // the process ends
	got := procEvents(b)
	want := []ProcEvent{{Fork: true, PID: 200, Parent: 100, At: 5}, {Exec: true, PID: 200, At: 7}, {PID: 200, At: 9}}
	if !slices.Equal(got, want) {
		t.Fatalf("events = %+v", got)
	}
	if got := procEvents(b[:10]); got != nil {
		t.Fatalf("a cut message: %+v", got)
	}
}
