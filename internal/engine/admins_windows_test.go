package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// withBorn makes bornOf say when each file was made (others: not known)
// for one test.
func withBorn(t *testing.T, born map[string]time.Time) {
	t.Helper()
	old := bornOf
	bornOf = func(p string) time.Time { return born[p] }
	t.Cleanup(func() { bornOf = old })
}

func noneCritical(t *testing.T, f *fakeOps, what string) {
	t.Helper()
	for _, a := range f.saved {
		if a.Tier == config.TierCritical {
			t.Fatalf("%s: critical %+v", what, a)
		}
	}
	if len(f.state.Frozen) != 0 || len(f.blocked) != 0 {
		t.Fatalf("%s: left frozen/blocked: %v %v", what, f.state.Frozen, f.blocked)
	}
}

func criticalFor(f *fakeOps, pid uint32) *alerts.Alert {
	for _, a := range f.saved {
		if a.Process != nil && a.Process.PID == pid && a.Tier == config.TierCritical {
			return a
		}
	}
	return nil
}

// A stealer given administrator rights (the person clicked yes) that
// hollows out a part of Windows and reads from inside it: the look for
// code that isn't from any file is made for an administrator's program
// too, and for a service's. Before, both were only "part of Windows".
func TestInjectedWindowsProgramRunningAsAdminIsCritical(t *testing.T) {
	e, f := setup("balanced")
	ras := `C:\Windows\SysWOW64\rasdial.exe`
	signed(f, ras, "Microsoft Windows")
	f.elevated[2400] = true
	f.injected[2400] = "the program running in it isn't its file on disk (it was hollowed out): something else runs inside it"
	e.HandleAccess(ev(2400, ras, chromeBait, 1))
	a := criticalFor(f, 2400)
	if a == nil || !a.Did(config.ActionFreeze) || !strings.Contains(a.Summary, "hollowed") {
		t.Fatalf("hollowed rasdial.exe as administrator: %+v", f.saved)
	}

	// The same as a service (session 0, SYSTEM): critical, not a quiet
	// "Windows component".
	e, f = setup("balanced")
	wer := `C:\Windows\System32\WerFault.exe`
	signed(f, wer, "Microsoft Windows")
	f.session0 = map[uint32]bool{2410: true}
	f.elevated[2410] = true
	f.injected[2410] = "it's running a whole program from memory that isn't backed by any file on disk (512 KB): code was injected into it"
	e.HandleAccess(ev(2410, wer, discordBait, 1))
	if a := criticalFor(f, 2410); a == nil || !a.Did(config.ActionFreeze) {
		t.Fatalf("injected Windows program running as a service: %+v", f.saved)
	}
}

// The honest side: a clean part of Windows run as administrator (the
// Malicious Software Removal Tool going through everything) and a clean
// service of Windows' (File History reading the Desktop) stay as they
// were: no catch, nothing frozen.
func TestCleanWindowsProgramsAsAdminStayAlone(t *testing.T) {
	e, f := setup("balanced")
	mrt := `C:\Windows\System32\MRT.exe`
	signed(f, mrt, "Microsoft Windows")
	f.elevated[2420] = true
	for _, b := range []string{discordBait, chromeBait, metamaskBait, awsBait, desktopBait} {
		e.HandleAccess(ev(2420, mrt, b, 1))
	}
	noneCritical(t, f, "MRT as administrator")

	e, f = setup("balanced")
	svc := `C:\Windows\System32\svchost.exe`
	signed(f, svc, "Microsoft Windows")
	f.session0 = map[uint32]bool{2421: true}
	f.elevated[2421] = true
	e.HandleAccess(ev(2421, svc, desktopBait, 1))
	noneCritical(t, f, "File History's svchost")
	if a := only(f); a == nil || a.Tier != config.TierInfo {
		t.Fatalf("a Windows service reading the Desktop: a note, got %+v", a)
	}
}

// A validly signed stealer (a stolen or bought certificate) given
// administrator rights: going through a wallet and then Discord's login
// within the minute is the same give-away as for any program, frozen in
// the event log's path and inside the open.
func TestSignedStealerRunningAsAdminIsCaughtByKinds(t *testing.T) {
	e, f := setup("balanced")
	img := `C:\Users\bob\AppData\Roaming\Helper\helper.exe`
	signed(f, img, "Shady Signing Co Ltd")
	f.elevated[2430] = true
	e.HandleAccess(ev(2430, img, metamaskBait, 1))
	if a := lastAlert(f); a == nil || a.Tier != config.TierWarn || a.Did(config.ActionFreeze) {
		t.Fatalf("one wallet: a warning, got %+v", a)
	}
	e.HandleAccess(ev(2430, img, discordBait, 1))
	a := lastAlert(f)
	if a.Tier != config.TierCritical || !a.Did(config.ActionFreeze) || !strings.Contains(a.Summary, "unrelated kinds of secrets") {
		t.Fatalf("a wallet, then Discord, as administrator: %+v", a)
	}

	// Inside the open.
	e, f = setup("balanced")
	e.cfg.InstantFreeze = true
	f.images[2431] = img
	signed(f, img, "Shady Signing Co Ltd")
	f.elevated[2431] = true
	if ok, why := e.DecideInstantWhy(2431, metamaskBait); ok {
		t.Fatalf("one wallet is a warning: %s", why)
	}
	if ok, why := e.DecideInstantWhy(2431, discordBait); !ok {
		t.Fatalf("a wallet, then Discord, as administrator: frozen inside the open, got %s", why)
	}
}

// Software installed in Program Files counts as an administrator's tool
// once it has been there a day: a backup or migration tool run as
// administrator goes through everything. One that appeared there minutes
// ago (a stealer given administrator rights copies itself in) doesn't.
func TestFreshProgramInProgramFilesGetsNoAdminPass(t *testing.T) {
	old := `C:\Program Files\Mover\mover.exe`
	fresh := `C:\Program Files\Updater\updater.exe`
	withBorn(t, map[string]time.Time{old: time.Now().Add(-40 * 24 * time.Hour), fresh: time.Now().Add(-2 * time.Minute)})

	e, f := setup("balanced")
	signed(f, old, "Mover Software Inc")
	f.elevated[2440] = true
	for _, b := range []string{metamaskBait, discordBait, chromeBait, desktopBait} {
		e.HandleAccess(ev(2440, old, b, 1))
	}
	noneCritical(t, f, "a migration tool installed long ago, as administrator")

	e, f = setup("balanced")
	signed(f, fresh, "Shady Signing Co Ltd")
	f.elevated[2441] = true
	e.HandleAccess(ev(2441, fresh, metamaskBait, 1))
	e.HandleAccess(ev(2441, fresh, discordBait, 1))
	if a := criticalFor(f, 2441); a == nil || !a.Did(config.ActionFreeze) {
		t.Fatalf("a signed program copied into Program Files minutes ago, as administrator: %+v", f.saved)
	}
}

// A security company's portable scanner (run from Downloads, as
// administrator) goes through everything: never a catch for that.
func TestPortableScannerAsAdminIsNoSweep(t *testing.T) {
	e, f := setup("balanced")
	kvrt := `C:\Users\bob\Downloads\KVRT.exe`
	f.sigs[kvrt] = provenance.Result{Signed: true, Valid: true, Signer: "AO Kaspersky Lab"}
	f.elevated[2450] = true
	for _, b := range []string{metamaskBait, discordBait, chromeBait, awsBait, desktopBait} {
		e.HandleAccess(ev(2450, kvrt, b, 1))
	}
	noneCritical(t, f, "a portable scanner as administrator")
}

// A signed program run as a service from a folder anyone can write to
// (ProgramData): unrelated kinds of secrets make it critical. A service
// installed in Program Files keeps its pass.
func TestSignedServiceFromAUserFolderIsCaughtByKinds(t *testing.T) {
	e, f := setup("balanced")
	agent := `C:\ProgramData\Vendor\agent.exe`
	signed(f, agent, "Vendor Inc")
	f.session0 = map[uint32]bool{2460: true, 2461: true}
	f.elevated[2460], f.elevated[2461] = true, true
	e.HandleAccess(ev(2460, agent, metamaskBait, 1))
	e.HandleAccess(ev(2460, agent, discordBait, 1))
	if a := criticalFor(f, 2460); a == nil || !a.Did(config.ActionFreeze) {
		t.Fatalf("a signed service from ProgramData going through a wallet and Discord: %+v", f.saved)
	}

	e, f = setup("balanced")
	bk := `C:\Program Files\Backup Co\backupsvc.exe`
	signed(f, bk, "Backup Co Ltd")
	f.session0 = map[uint32]bool{2461: true}
	f.elevated[2461] = true
	for _, b := range []string{metamaskBait, discordBait, chromeBait, desktopBait} {
		e.HandleAccess(ev(2461, bk, b, 1))
	}
	noneCritical(t, f, "a backup service installed in Program Files")
}
