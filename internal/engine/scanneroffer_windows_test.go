package engine

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Windows: an installed scanner (signed, in Program Files, as osquery's
// MSI puts osqueryi.exe) typed in PowerShell in Windows Terminal is
// judged as itself, not as a typed command (Verdict.Typed is only for the
// shells, Windows' own tools and Git's: classify's typedReader): let go
// once, held at its second secret, and that hold offers "This is my
// scanner", as on Linux and the Mac.
func TestScannerTypedInPowerShellHeldIsOffered(t *testing.T) {
	const (
		ps   = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
		term = `C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.21.0.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe`
		expl = `C:\Windows\explorer.exe`
	)
	ms := provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Corporation"}
	heldScannerOffered(t, func(o *quitOps, pid uint32) {
		for _, p := range []string{ps, term, expl} {
			o.sigs[p] = ms
		}
		o.images[600], o.images[500], o.images[400] = ps, term, expl
		o.parents[pid] = []procinfo.Ancestor{{PID: 600, CreateTime: o.CreateTime(600), Image: ps},
			{PID: 500, CreateTime: o.CreateTime(500), Image: term}, {PID: 400, CreateTime: o.CreateTime(400), Image: expl}}
		o.cmds[600] = "powershell.exe"
	})
}
