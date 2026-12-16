package engine

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// A program whose parent has exited, where only the start reports name
// what started that parent: it is never frozen as a program from a folder
// you marked untrusted, never "started by" it on a honey alert, and never
// tied to a warned program for a second strike. A starter the kernel's
// record confirms still is, in each.
func TestRecordOnlyLinkGivesNoUntrustedHoneyOrStrike(t *testing.T) {
	const (
		tool   = `D:\Games\Cracked\Game.exe`
		loader = `C:\Users\bob\AppData\Local\Temp\x\up.exe`
		helper = `C:\Windows\System32\cmd.exe`
		reader = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	)
	for _, confirmed := range []bool{true, false} {
		world := func(starter string) (*Engine, *fakeOps) {
			e, f := setup("balanced")
			e.cfg.Untrusted = []config.UntrustedFolder{{Path: `D:\Games\Cracked`}}
			e.Configure(e.cfg, stateWithAll())
			f.images[700], f.images[100] = reader, starter
			f.gone[200] = true // (the helper between them has exited)
			f.parents[700] = []procinfo.Ancestor{{PID: 200, Image: helper, CreateTime: 2}}
			f.lineage[700] = []procinfo.Ancestor{{PID: 200, Image: helper, CreateTime: 2, Exited: true},
				{PID: 100, Image: starter, CreateTime: 1, Unconfirmed: !confirmed}}
			f.created = map[uint32]int64{700: 7, 100: 1}
			return e, f
		}
		e, _ := world(tool)
		if got := e.untrustedRoot(e.classifier, 700); (got == 100) != confirmed {
			t.Errorf("confirmed %v: untrusted root %d", confirmed, got)
		}
		e, _ = world(loader)
		if got := e.honeyDriver(e.classifier, 700, reader); (got == "started:up.exe") != confirmed {
			t.Errorf("confirmed %v: honey driver %q", confirmed, got)
		}
		e, _ = world(loader)
		e.strikes = map[strikeKey]*firstStrike{{100, 1}: {image: loader, at: time.Now()}}
		if k, fs := e.firstStrikeOf(700, 7); (fs != nil && k.pid == 100) != confirmed {
			t.Errorf("confirmed %v: second strike tied to %+v", confirmed, k)
		}
	}
}
