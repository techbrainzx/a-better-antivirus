package engine

import (
	"errors"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/pasted"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// A stealer a command entered in the Run box started (the paste scam): the
// alert says so, from the Run box history of the person whose Explorer
// started it; nothing without a real match.
func TestEnteredInTheRunBox(t *testing.T) {
	const (
		upd  = `C:\Users\bob\AppData\Local\Temp\upd.exe`
		ps   = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
		expl = `C:\Windows\explorer.exe`
		bob  = "S-1-5-21-1-2-3-1001"
		amy  = "S-1-5-21-1-2-3-1002"
		psCL = `"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -w h -c "& $env:TEMP\upd.exe" # I am not a robot`
		mru  = `powershell -w h -c "& $env:TEMP\upd.exe" # I am not a robot\1`
	)
	oldSID, oldRead := userSID, readHistory
	t.Cleanup(func() { userSID, readHistory = oldSID, oldRead })
	for _, c := range []struct {
		name    string
		exited  bool              // PowerShell had exited: the record's command line
		owner   string            // whose Explorer it is
		history map[string]string // the newest Run-box entry by person
		want    string
		unconf  bool // (exited) only the record's start reports say PowerShell started it
	}{
		{"matches", false, bob, map[string]string{bob: mru}, pasted.RunBox, false},
		{"the launcher had exited", true, bob, map[string]string{bob: mru}, pasted.RunBox, false},
		{"wiped", false, bob, map[string]string{bob: `notepad\1`}, "", false},
		{"someone else's history", false, amy, map[string]string{bob: mru}, "", false},
		// (never tied to the person's Run box on the start reports' word)
		{"the launcher had exited, unconfirmed", true, bob, map[string]string{bob: mru}, "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			var read []string
			userSID = func(pid uint32) (string, error) {
				if pid == 480 {
					return c.owner, nil
				}
				return "", errors.New("not Explorer")
			}
			readHistory = func(sid string) pasted.History {
				read = append(read, sid)
				if e, ok := c.history[sid]; ok {
					return pasted.History{Run: []string{e}}
				}
				return pasted.History{}
			}
			e, f := setup("balanced")
			signed(f, ps, "Microsoft Windows")
			signed(f, expl, "Microsoft Windows")
			f.images[500] = upd
			if c.exited {
				f.lineage[500] = []procinfo.Ancestor{{PID: 490, Image: ps, CreateTime: 1, Exited: true, CmdLine: psCL, Unconfirmed: c.unconf}, {PID: 480, Image: expl, CreateTime: 1, Unconfirmed: c.unconf}}
			} else {
				f.parents[500] = []procinfo.Ancestor{{PID: 490, Image: ps, CreateTime: 1}, {PID: 480, Image: expl, CreateTime: 1}}
				f.cmdlines[490] = psCL
			}
			e.HandleAccess(ev(500, upd, chromeBait, 1))
			a := only(f)
			if a == nil || a.Process == nil {
				t.Fatalf("no alert")
			}
			got := ""
			if a.Process.Entered != nil {
				got = a.Process.Entered.Where
				if a.Process.Entered.Command != mru[:len(mru)-2] {
					t.Errorf("command %q", a.Process.Entered.Command)
				}
			}
			if got != c.want {
				t.Fatalf("entered %q, want %q", got, c.want)
			}
			for _, s := range read {
				if s != c.owner {
					t.Fatalf("read %s's history; Explorer is %s's", s, c.owner)
				}
			}
		})
	}
}
