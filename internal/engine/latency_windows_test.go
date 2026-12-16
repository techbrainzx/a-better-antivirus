package engine

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

// "ABA froze it 0.1 s later" is when the instant path's freeze was done,
// not when the alert was put together (test 2026-12-10, R4: frozen 107 ms
// after the open, said as 0.62 s on the card, the report, History).
func TestInstantLatencyIsTheFreeze(t *testing.T) {
	e, f := setup("balanced")
	e.cfg.InstantFreeze = true
	f.images[200] = `C:\Users\bob\Downloads\NitroGen-Free.exe`
	if !e.DecideInstant(200, discordBait) {
		t.Fatal("an unsigned download opening the Discord bait is frozen at once")
	}
	at := time.Now().Add(-700 * time.Millisecond) // the alert comes 0.7 s after the open
	e.HandleFrozenOpen(&detect.Access{PID: 200, Path: discordBait, Op: detect.OpRead, Time: at, FrozeAt: at.Add(107 * time.Millisecond)}, []uint32{200})
	a := lastAlert(f)
	if a == nil || a.LatencyMS != 107 {
		t.Fatalf("latency %+v, want 107 ms", a)
	}
}
