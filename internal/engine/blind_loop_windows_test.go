package engine

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// A program making the same change again and again against ABA: each time
// put back, and the one alert stays small (the first changes, the last,
// and a count).
func TestDefenderReAddLoopAlertStaysSmall(t *testing.T) {
	e, f := blindSetup("balanced")
	f.images[100] = blindLoader
	n := 0
	const times = 300
	for i := 0; i < times; i++ {
		pid := uint32(1000 + i)
		f.gone[pid] = true
		f.lineage[pid] = []procinfo.Ancestor{{PID: 100, Image: blindLoader, CreateTime: 1, Unconfirmed: true}}
		oa := putBackCounter("exclusion", "exclusion loop", pid, &n)
		oa.Time = time.Now().Add(time.Duration(i+1) * time.Millisecond)
		e.HandleAccess(oa)
		time.Sleep(50 * time.Microsecond)
	}
	if n != times {
		t.Fatalf("put back %d of %d", n, times)
	}
	for _, a := range f.saved {
		if len(a.Baits) > joinedKept || len(a.Verdict.Reasons) > joinedKept+12 || len(a.Actions) > 2*joinedKept+2 {
			t.Fatalf("an alert grew: %d changes, %d lines, %d actions", len(a.Baits), len(a.Verdict.Reasons), len(a.Actions))
		}
	}
}
