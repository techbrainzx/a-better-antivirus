package engine

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

func init() {
	windowsEnv = func(c *classify.Classifier) {
		c.Env = classify.Env{WinDir: `C:\Windows`, WinTemp: `C:\Windows\Temp`, ProgramFiles: `C:\Program Files`, ProgramFilesX86: `C:\Program Files (x86)`, ProgramData: `C:\ProgramData`}
	}
}

// A caught Windows program that only ran someone's code (rundll32 told to
// run a DLL from Downloads, like powershell.exe -File x.ps1) is frozen, but
// its FILE never loses its internet: a firewall rule for rundll32.exe or
// powershell.exe stops every copy of it, yours too. Only the processes
// caught are dealt with.
func TestSharedWindowsProgramIsNotCutForEveryone(t *testing.T) {
	e, f := setup("balanced")
	dll := `C:\Users\bob\Downloads\evil.dll`
	f.images[100] = rundll32
	f.sigs[rundll32] = provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows", Catalog: true}
	f.forensics = func(pid uint32, p *alerts.Process) {
		p.CommandLine = `rundll32.exe evil.dll,Start`
		p.Hosted = &alerts.Hosted{Kind: "dll", Path: dll, Entry: "Start", Cwd: filepath.Dir(dll), UserSID: "S-1-5-21-1"}
	}
	e.HandleAccess(ev(100, rundll32, desktopBait, 1))
	a := lastAlert(f)
	if a == nil {
		t.Fatal("no alert")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, b := range f.blocked {
		if strings.EqualFold(b, rundll32) {
			t.Fatalf("rundll32.exe cut off for everyone: %v", f.blocked)
		}
	}
	if a.Did(config.ActionFreeze) && hasPID(f.suspended, 100) && !hasPID(f.cutPIDs, 100) {
		t.Fatalf("frozen, but its processes weren't the ones cut: %v", f.cutPIDs)
	}
}
