package service

import (
	"sync"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

// A program's second bait open, while its first is being decided, waits for
// that decision and learns how it ended; once it's over, the next open is
// first again. Another program, or a new one that got the same number, isn't
// held behind it.
func TestOpenHoldsMakeOtherOpensWaitForTheFirst(t *testing.T) {
	var h openHolds
	stealer := holdKey{pid: 42, ct: 1000}
	first, _, end := h.begin(stealer)
	if !first || !h.pending(stealer) {
		t.Fatal("the first open should be first, and pending")
	}
	other, wait, _ := h.begin(stealer)
	if other {
		t.Fatal("a second open while the first is decided shouldn't be first")
	}
	for _, k := range []holdKey{{pid: 7, ct: 1000}, {pid: 42, ct: 2000}} {
		if f, _, e := h.begin(k); !f {
			t.Fatalf("%+v is held behind another program", k)
		} else {
			e(false)
		}
	}
	var wg sync.WaitGroup
	wg.Add(1)
	var got bool
	go func() {
		defer wg.Done()
		<-wait.done
		got = h.frozen(wait)
	}()
	select {
	case <-wait.done:
		t.Fatal("released before the first decision ended")
	case <-time.After(50 * time.Millisecond):
	}
	end(true)
	wg.Wait()
	if !got {
		t.Error("the held open should learn the program was frozen")
	}
	if h.pending(stealer) {
		t.Error("still pending after the decision")
	}
	if again, _, end2 := h.begin(stealer); !again {
		t.Error("after the decision, the next open is decided afresh")
	} else {
		end2(false)
	}
}

// Only opens a watcher reported while still paused may wait (Windows: the
// ones suspect marked, one mark per open).
func TestOpenHoldsHeldMarksAreUsedOnce(t *testing.T) {
	var h openHolds
	k := holdKey{pid: 42, ct: 1}
	if h.takeHeld(k) {
		t.Fatal("unmarked open counted as held")
	}
	h.markHeld(k)
	h.markHeld(k)
	if !h.takeHeld(k) || !h.takeHeld(k) || h.takeHeld(k) {
		t.Fatal("each mark should be used exactly once")
	}
}

// An opener that exited before the instant path could look at it (pc-r3:
// one of a burst of ten went unreported) is handed on as the process ABA's
// record of process starts knew: its start and program, so the handlers
// judge it as the reader it was. Unknown to the record: nothing is made up.
func TestExitedOpener(t *testing.T) {
	at := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	rec := func(pid uint32, when time.Time) (int64, string) {
		if pid == 9972 && when.Equal(at) {
			return 1234, `C:\Users\a\Downloads\burst7.exe`
		}
		return 0, ""
	}
	oa, ok := exitedOpener(9972, `C:\Users\a\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Web Data`, detect.OpRead, at, rec)
	if !ok || oa.PID != 9972 || oa.Created != 1234 || oa.Image != `C:\Users\a\Downloads\burst7.exe` || oa.Op != detect.OpRead || !oa.Time.Equal(at) || oa.Exited {
		t.Fatalf("%+v %v", oa, ok)
	}
	if _, ok := exitedOpener(5, "x", detect.OpRead, at, rec); ok {
		t.Fatal("made up a process the record doesn't know")
	}
}
