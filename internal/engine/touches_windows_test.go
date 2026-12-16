package engine

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Every bait touch is counted for the 30-day chart (the activity chart):
// quietly ignored ones (Defender, a program you trust), quiet notes, and
// alerts; never ABA itself, files that aren't baits, or a safe test.
func TestTouchesAreCounted(t *testing.T) {
	e, f := setup("balanced")
	var quiet, loud int
	e.Touched = func(at time.Time, q bool) {
		if at.IsZero() {
			t.Error("no time")
		}
		if q {
			quiet++
		} else {
			loud++
		}
	}
	e.HandleAccess(ev(1, `C:\Users\bob\Downloads\x.exe`, `C:\not\a\bait.txt`, 1))
	e.HandleAccess(ev(999, `C:\Program Files\File Access Monitor\famsvc.exe`, desktopBait, 1)) // ourselves
	def := `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1-0\MsMpEng.exe`
	f.sigs[def] = provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Corporation"}
	first := ev(5, def, desktopBait, 1)
	again := *first       // the same read, logged twice (Windows logs an open and a read)
	e.HandleAccess(first) // ignored: 1 quiet
	e.HandleAccess(&again)
	if quiet != 1 || loud != 0 {
		t.Fatalf("after Defender: quiet %d, alerts %d", quiet, loud)
	}
	f.images[3000] = edgeExe
	signed(f, edgeExe, "Microsoft Corporation")
	e.HandleAccess(ev(3000, edgeExe, desktopBait, 1)) // noted quietly: 2 quiet
	if quiet != 2 || loud != 0 {
		t.Fatalf("after Edge: quiet %d, alerts %d", quiet, loud)
	}
	img := `C:\Users\bob\Downloads\NitroGen-Free.exe`
	f.images[4000] = img
	e.HandleAccess(ev(4000, img, desktopBait, 1))
	e.HandleAccess(ev(4000, img, awsBait, 1)) // the same alert, one more bait
	if quiet != 2 || loud != 2 {
		t.Fatalf("after a stealer: quiet %d, alerts %d", quiet, loud)
	}
	f.test = &TestRequest{PID: 500}
	e.HandleAccess(ev(500, `C:\Users\bob\AppData\Local\Temp\aba-test-reader.exe`, desktopBait, 1))
	if quiet != 2 || loud != 2 {
		t.Fatalf("a test was counted: quiet %d, alerts %d", quiet, loud)
	}
}
