package engine

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/trusted"
)

// A touch by a program ABA trusts outright (here "This is my scanner") makes
// no alert and is counted quietly; Trusted is told who it was, why and which
// bait, once per touch as the count is (Windows logs a read twice). The
// same without the counts: the record doesn't hang on them.
func TestTrustedTouchesSayWhoAndWhy(t *testing.T) {
	for _, counted := range []bool{true, false} {
		e, o, scanner, baits := scannerWorld(t)
		type note struct{ image, why, detail, bait string }
		var mu sync.Mutex
		var notes []note
		quiet, loud := 0, 0
		if counted {
			e.Touched = func(_ time.Time, q bool) {
				mu.Lock()
				defer mu.Unlock()
				if q {
					quiet++
				} else {
					loud++
				}
			}
		}
		e.Trusted = func(at time.Time, image, why, detail, bait string) {
			mu.Lock()
			defer mu.Unlock()
			if at.IsZero() {
				t.Error("no time")
			}
			notes = append(notes, note{image, why, detail, bait})
		}
		const pid = 7201
		o.images[pid] = scanner
		first := &detect.Access{Time: time.Now().Truncate(time.Second), Op: detect.OpRead, Path: baits[0], PID: pid, Image: scanner}
		again := *first
		e.HandleAccess(first)
		e.HandleAccess(&again) // (the same read, logged twice)
		read(e, pid, scanner, baits[1])
		if as := o.alerts(); len(as) != 0 {
			t.Fatalf("your scanner's reads alerted: %s", alertWords(as))
		}
		mu.Lock()
		if len(notes) != 2 || (counted && (quiet != 2 || loud != 0)) {
			t.Fatalf("counted=%v: %d notes, quiet %d, alerts %d: %+v", counted, len(notes), quiet, loud, notes)
		}
		for _, n := range notes {
			if n.image != scanner || n.why != trusted.WhyScanner || !strings.Contains(n.detail, "scanner") || n.bait == "" {
				t.Fatalf("a note says the wrong thing: %+v", n)
			}
		}
		if notes[0].bait == notes[1].bait {
			t.Fatalf("two baits, one name: %+v", notes)
		}
		mu.Unlock()
	}
}

// A touch that makes an alert is listed by the alert: never a trusted note.
func TestAlertedTouchIsNoTrustedNote(t *testing.T) {
	e, o, _, _, baits := answeredWorld(t)
	var notes int
	e.Trusted = func(time.Time, string, string, string, string) { notes++ }
	img := "/tmp/NitroGen-Free"
	if strings.Contains(baits[0], `\`) {
		img = `C:\Users\bob\Downloads\NitroGen-Free.exe`
	}
	o.images[7301] = img
	read(e, 7301, img, baits[0])
	if len(o.alerts()) == 0 {
		t.Skip("this world didn't alert on an unknown reader")
	}
	if notes != 0 {
		t.Fatalf("an alerted touch was noted as trusted (%d)", notes)
	}
}
