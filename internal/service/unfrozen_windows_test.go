package service

import (
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/engine"
	"github.com/vulnix0x4/a-better-antivirus/internal/logx"
)

// B15 (test, run 3): a burst stealer decided for freezing had read its bait
// and was exiting by then: the freeze failed (STATUS_PROCESS_IS_TERMINATING)
// and no alert came at all, the event log's word of the read never arriving.
// A reader whose freeze fails is still reported, through the event log's
// handlers, as the process it was.
func TestReaderWhoseFreezeFailedIsStillReported(t *testing.T) {
	// A process that has exited, its number still held (the way a stealer
	// is while it's exiting): suspending it fails.
	cmd := exec.Command("cmd.exe", "/c", "exit")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Wait() // (holds its handle until then)
	pid := uint32(cmd.Process.Pid)
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	if err != nil {
		t.Fatal(err)
	}
	windows.WaitForSingleObject(h, 10000)
	windows.CloseHandle(h)

	s := &server{log: logx.New(filepath.Join(t.TempDir(), "service.log"), false)}
	s.eng = engine.New(s, 1)
	done := make(chan struct{})
	defer close(done)
	got := make(chan *detect.Access, 4)
	s.events.Store(newDispatcher(done, func(oa *detect.Access) { got <- oa }))

	bait := `C:\Users\bob\.aws\credentials`
	at := time.Now()
	if s.freezeOpener(bait, detect.OpRead, at, pid, "a test") {
		t.Fatal("an exited process was reported frozen")
	}
	select {
	case oa := <-got:
		if oa.PID != pid || oa.Path != bait || oa.Op != detect.OpRead || !oa.Time.Equal(at) || oa.Created == 0 {
			t.Fatalf("reported as %+v", oa)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a reader whose freeze failed wasn't reported")
	}
}
