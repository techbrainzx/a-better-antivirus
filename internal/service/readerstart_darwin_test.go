package service

import (
	"os"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/eswatch"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// A bait reader is passed on by when it started, not by its number alone:
// eslogger's start time and the running process's are the kernel's same
// p_start, to the microsecond, or it has exited and its number may be
// someone else's. Then the engine never touches that number.
func TestReaderStart(t *testing.T) {
	me := uint32(os.Getpid())
	ct, err := procinfo.CreateTime(me)
	if err != nil {
		t.Skip(err)
	}
	at := time.UnixMicro(ct)
	if c, gone := readerStart(eswatch.Process{PID: me, Started: at}); c != ct || gone {
		t.Fatalf("running: %d %v, want %d", c, gone, ct)
	}
	// Another process with the number, started a moment after the reader
	// quit (Linux test: 4.7 ms): not the reader.
	if c, gone := readerStart(eswatch.Process{PID: me, Started: at.Add(-5 * time.Millisecond)}); c != at.Add(-5*time.Millisecond).UnixMicro() || !gone {
		t.Fatalf("number reused 5 ms after: %d %v", c, gone)
	}
	// Its number taken since by another program (this one, started earlier).
	if c, gone := readerStart(eswatch.Process{PID: me, Started: at.Add(time.Minute)}); c != at.Add(time.Minute).UnixMicro() || !gone {
		t.Fatalf("number reused: %d %v", c, gone)
	}
	// Exited, its number free.
	if c, gone := readerStart(eswatch.Process{PID: 4000000001, Started: at}); c != ct || !gone {
		t.Fatalf("exited: %d %v", c, gone)
	}
	if c, gone := readerStart(eswatch.Process{PID: 4000000001}); c != 0 || !gone {
		t.Fatalf("exited, no start time: %d %v", c, gone)
	}
	if c, gone := readerStart(eswatch.Process{PID: me}); c != ct || gone {
		t.Fatalf("running, no start time: %d %v", c, gone)
	}
}
