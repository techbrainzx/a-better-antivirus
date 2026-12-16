package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// Round 2 of 2026-12-14 (docs/typed-and-budget.md). This replaces "a
// robocopy typed at a terminal is one warning, whatever it copies": one
// command reading more than one bait in one run is a sweep, held at the
// second whatever the destination, typed or not. Round 3: a copy tool
// gets no look on baits, held at its first; the terminal and the shell keep running
// (only the command is frozen); "Let it run" lets the terminals' commands
// read for the rest of the day.
func TestBudgetTypedRobocopyIsHeldAtItsFirstBait(t *testing.T) {
	sys := filepath.Join(os.Getenv("SystemRoot"), "System32")
	robocopy := filepath.Join(sys, "Robocopy.exe")
	const (
		pwsh = `C:\Program Files\PowerShell\7\pwsh.exe`
		wt   = `C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.21.3231.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe`
	)
	for _, dest := range []string{`D:\Backup`, `C:\Temp\copy`} {
		e, f := setup("standard")
		e.Configure(e.cfg, stateWithAll())
		signed(f, robocopy, "Microsoft Windows")
		signed(f, pwsh, "Microsoft Corporation")
		signed(f, wt, "Microsoft Corporation")
		e.classifier.Environ = func(uint32) []string { return nil }
		f.images[50] = robocopy
		f.cmdlines[50] = robocopy + ` C:\Users\bob ` + dest + ` /E`
		f.cmdlines[20] = `"` + pwsh + `"`
		f.parents[50] = []procinfo.Ancestor{{PID: 20, Image: pwsh, CreateTime: 1}, {PID: 10, Image: wt, CreateTime: 1}}
		f.parents[20] = []procinfo.Ancestor{{PID: 10, Image: wt, CreateTime: 1}}
		f.offspring[20] = []Offspring{{PID: 50, PPID: 20, Image: robocopy, Started: time.Now(), Depth: 1, CreateTime: 1}}

		// (Round 3: a copy tool gets no look on baits: held at its first,
		// whatever the destination; only the command, never the shell or
		// the terminal.)
		e.HandleAccess(ev(50, robocopy, desktopBait, 1))
		a := lastAlert(f)
		if a == nil || a.Tier != config.TierCritical || a.Verdict.Budget == nil || !hasPID(f.suspended, 50) {
			t.Fatalf("to %s, first bait: %+v (suspended %v)", dest, a, f.suspended)
		}
		if hasPID(f.suspended, 20) || hasPID(f.suspended, 10) {
			t.Fatalf("to %s: the shell or the terminal frozen: %v", dest, f.suspended)
		}
		if !strings.Contains(strings.Join(a.Verdict.Reasons, " "), "Was this you?") {
			t.Fatalf("to %s: %v", dest, a.Verdict.Reasons)
		}
	}
}
