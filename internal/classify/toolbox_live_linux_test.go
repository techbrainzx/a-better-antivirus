package classify

import (
	"os"
	"strconv"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// ABA_TB_PID=<pid of a program typed in a toolbox, still running>, as root:
// LiveView through the real look at processes, the reader taken as exited.
func TestToolboxLiveViewLive(t *testing.T) {
	n, err := strconv.Atoi(os.Getenv("ABA_TB_PID"))
	if err != nil {
		t.Skip("ABA_TB_PID not set")
	}
	pid := uint32(n)
	image := view.Image(pid)
	Remember(pid)
	traceMu.Lock()
	tr := traceCache[pid]
	traceMu.Unlock()
	for _, l := range tr.links {
		t.Logf("link pid=%d image=%s started=%d now=%s", l.pid, l.image, view.Started(l.pid), view.Image(l.pid))
	}
	t.Logf("toolbox: %+v", toolboxOf(tr.links))
	started := view.Started
	t.Cleanup(func() { view.Started = started })
	view.Started = func(p uint32) int64 {
		if p == pid {
			return 0
		}
		return started(p)
	}
	lv := LiveView(pid, image)
	t.Logf("image %s -> %q", image, lv)
	if lv == "" {
		t.Fatal("no live view")
	}
	sum, err := procinfo.FileSHA256(lv)
	self, _ := procinfo.FileSHA256(image)
	t.Logf("sha256 via live view: %s (%v); via itself: %s", sum, err, self)
	if sum == "" || sum != self {
		t.Fatal("no fingerprint")
	}
}
