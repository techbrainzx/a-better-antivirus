package engine

import (
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// slowSigOps makes every signature check take d: an alert takes that long
// to make, as on a slow PC.
type slowSigOps struct {
	*quitOps
	d time.Duration
}

func (s *slowSigOps) Verify(p string) provenance.Result {
	time.Sleep(s.d)
	return s.quitOps.Verify(p)
}
func (s *slowSigOps) VerifyWithin(p string, _ time.Duration) provenance.Result { return s.Verify(p) }

// N2 (PC test 2026-12-14): Windows 11's Notepad opens a file twice, and the
// event log's two words of it came a few ms apart, each to a worker of its
// own: two identical alerts for one open. One open by one program is one
// alert; another program's open at the same moment is still its own alert.
func TestTwoWordsOfOneOpenAreOneAlert(t *testing.T) {
	e, o, own, bait := quitEngine(t)
	e.Ops = &slowSigOps{o, 150 * time.Millisecond}
	other := filepath.Join(t.TempDir(), "helper9")
	if runtime.GOOS == "windows" {
		other += ".exe"
	}
	if err := os.WriteFile(other, []byte("y"), 0o755); err != nil {
		t.Fatal(err)
	}
	o.images[7001], o.images[7002] = own, other
	var wg sync.WaitGroup
	for _, r := range []struct {
		pid   uint32
		image string
	}{{7001, own}, {7001, own}, {7002, other}} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			read(e, r.pid, r.image, bait)
		}()
	}
	wg.Wait()
	per := map[uint32]int{}
	for _, a := range byID(o) {
		if a.Process != nil {
			per[a.Process.PID]++
		}
	}
	if per[7001] != 1 {
		t.Errorf("one program's one open: %d alerts, want 1", per[7001])
	}
	if per[7002] != 1 {
		t.Errorf("another program's open at the same moment: %d alerts, want its own 1", per[7002])
	}
	if n := len(byID(o)); n != 2 {
		t.Errorf("%d alerts in all, want 2", n)
	}
}
