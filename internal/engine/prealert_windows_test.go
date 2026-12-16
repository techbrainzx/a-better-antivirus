package engine

import (
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
	"github.com/vulnix0x4/a-better-antivirus/internal/wintest"
)

// A signed program in a user folder whose loaded DLLs ABA couldn't all
// check (a slow laptop, a cold cache) keeps its verdict, with the reason
// said: a genuine app reading its own decoy isn't frozen for that.
func TestSideloadUnsureIsSaidNotHeldAgainst(t *testing.T) {
	e, f := setup("balanced")
	img := `C:\Users\bob\Downloads\Setup\VendorUpdater.exe`
	signed(f, img, "Vendor Inc")
	f.sideUnsure[100] = "it couldn't check version.dll (checking it took too long)"
	e.HandleAccess(ev(100, img, desktopBait, 1))
	a := only(f)
	if a == nil || a.Tier != config.TierWarn || len(f.state.Frozen) != 0 || !strings.Contains(strings.Join(a.Verdict.Reasons, "; "), "couldn't check everything it loaded") {
		t.Fatalf("%+v", a)
	}
	// The genuine app reading its own decoy stays the decoy's owner.
	e2, f2 := setup("balanced")
	installed := `C:\Users\bob\AppData\Local\Discord\app-1.0.9172\Discord.exe`
	signed(f2, installed, "Discord Inc.")
	f2.sideUnsure[300] = "ABA couldn't finish listing what it had loaded"
	e2.HandleAccess(ev(300, installed, discordBait, 1))
	if a := only(f2); len(f2.retired) != 1 || a.Kind != alerts.KindDecoyRetired || a.Tier == config.TierCritical {
		t.Fatalf("genuine install, unsure: %+v retired=%v", a, f2.retired)
	}
}

// The program's own fingerprint and download mark aren't read before the
// alert (its file is its choice: held, padded, behind a link); they're
// added once it's out, from the safe look.
func TestProgramFingerprintAfterTheAlert(t *testing.T) {
	e, f := setup("balanced")
	img := `C:\Users\bob\AppData\Local\Temp\x\stealer.exe`
	f.images[100] = img
	f.hashes[img] = "ff00"
	e.HandleAccess(ev(100, img, desktopBait, 1))
	// The alert as it first went out (a copy: the saved alert itself gets
	// its fingerprint a moment later, which a slow PC may already have
	// done by the time it's looked at here).
	f.mu.Lock()
	var first alerts.Process
	n := 0
	for _, a := range f.firstSaved {
		if a.Process != nil {
			first, n = *a.Process, n+1
		}
	}
	f.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d alerts went out", n)
	}
	if first.SHA256 != "" {
		t.Fatalf("fingerprinted before the alert: %q", first.SHA256)
	}
	a := savedWhere(t, f, func(a *alerts.Alert) bool { return a.Process.SHA256 != "" })
	if a.Process.SHA256 != "ff00" {
		t.Fatalf("fingerprint %q", a.Process.SHA256)
	}
}

// A read noted quietly (no popup, nothing frozen) gets its program's
// details all the same.
func TestQuietAlertGetsDetails(t *testing.T) {
	e, f := setup("balanced")
	f.images[3000] = edgeExe
	signed(f, edgeExe, "Microsoft Corporation")
	f.hashes[edgeExe] = "ed6e"
	e.HandleAccess(ev(3000, edgeExe, desktopBait, 1))
	a := savedWhere(t, f, func(a *alerts.Alert) bool { return a.Process.SHA256 != "" })
	if a.Status != alerts.StatusNoted || a.Process.SHA256 != "ed6e" || len(f.desktop) != 0 {
		t.Fatalf("status %s sha %q popups %v", a.Status, a.Process.SHA256, f.desktop)
	}
}

// ProcessDetails (before the alert) reads nothing of the program's file:
// no fingerprint, no download mark.
func TestProcessDetailsReadsNoFile(t *testing.T) {
	wintest.NeedsWindows(t, "another process's command line (Wine doesn't give it)")
	c := exec.Command(`C:\Windows\System32\PING.EXE`, "-n", "20", "127.0.0.1")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { c.Process.Kill(); c.Wait() }()
	time.Sleep(200 * time.Millisecond)
	p := &alerts.Process{PID: uint32(c.Process.Pid), Image: `C:\Windows\System32\PING.EXE`}
	ProcessDetails(p.PID, p)
	if p.SHA256 != "" || p.Origin != nil {
		t.Fatalf("read before the alert: sha %q origin %+v", p.SHA256, p.Origin)
	}
	if p.CommandLine == "" {
		t.Error("the command line is still read")
	}
}

// An administrator's program from a folder only administrators can write
// to whose signature couldn't be checked in time isn't frozen on the spot
// for that: the event log judges its read.
func TestUnknownSignatureInAdminFolderNotFrozenOnTheSpot(t *testing.T) {
	if !instantJudgesAdmins {
		t.Skip("the instant path leaves administrators to the event log anyway")
	}
	e, f := setup("balanced")
	img := `C:\Program Files\Vendor\tool.exe`
	f.images[777] = img
	f.sigs[img] = safefile.Unchecked(safefile.SkipSlow)
	ok, why := e.DecideInstantOpWhy(777, desktopBait, detect.OpRead)
	if ok || !strings.Contains(why, "couldn't be checked in time") {
		t.Fatalf("froze it: %v %q", ok, why)
	}
}

// No pass for what the program caused itself (holding its own file, a
// link: taken as unsigned), nor for ABA being too busy to look, nor in the
// Windows folders anyone can write to: frozen on the spot, as before the
// checks were bounded.
func TestNoPassForWhatTheProgramCaused(t *testing.T) {
	if !instantJudgesAdmins {
		t.Skip("the instant path leaves administrators to the event log anyway")
	}
	for name, c := range map[string]struct {
		img    string
		sig    provenance.Result
		freeze bool
	}{
		"held, in the Windows folder":     {`C:\Windows\System32\upd.exe`, safefile.Unchecked(safefile.SkipHeld), true},
		"behind a link, in Program Files": {`C:\Program Files\Vendor\tool.exe`, safefile.Unchecked(safefile.SkipLink), false},
		"slow, in C:\\Windows\\Tasks":     {`C:\Windows\Tasks\upd.exe`, safefile.Unchecked(safefile.SkipSlow), true},
		"held, in C:\\Windows\\Tasks":     {`C:\Windows\Tasks\upd.exe`, safefile.Unchecked(safefile.SkipHeld), true},
		"busy, in the Windows folder":     {`C:\Windows\System32\upd.exe`, safefile.Unchecked(safefile.SkipBusy), false},
		"busy, in Program Files":          {`C:\Program Files\Vendor\tool.exe`, safefile.Unchecked(safefile.SkipBusy), false},
	} {
		e, f := setup("balanced")
		f.images[777] = c.img
		f.sigs[c.img] = c.sig
		ok, why := e.DecideInstantOpWhy(777, desktopBait, detect.OpRead)
		if strings.Contains(why, "couldn't be checked in time") {
			t.Errorf("%s: a pass: %q", name, why)
		}
		if ok != c.freeze {
			t.Errorf("%s: frozen %v, want %v (%q)", name, ok, c.freeze, why)
		}
	}
}

// A warning's program is fingerprinted only when it's small (cheapProgram);
// a critical one's up to maxProgram.
func TestWarningsGetCheapDetails(t *testing.T) {
	for _, c := range []struct {
		name string
		img  string
		sig  provenance.Result
		max  int64
	}{
		{"warning", `C:\Users\bob\AppData\Local\Programs\Tool\tool.exe`, provenance.Result{Signed: true, Valid: true, Signer: "Tool Inc"}, cheapProgram},
		{"critical", `C:\Users\bob\AppData\Local\Temp\x\stealer.exe`, provenance.Result{}, maxProgram},
	} {
		e, f := setup("balanced")
		f.sigs[c.img] = c.sig
		var mu sync.Mutex
		var max int64
		f.examine = func(p string, o safefile.Options) safefile.Facts {
			// (Only the fingerprint read: the download mark is read too,
			// before the alert and after it for "How it got here", and
			// hashes nothing.)
			if p == c.img && !o.ZoneOnly && !o.NoHash {
				mu.Lock()
				max = o.MaxHash
				mu.Unlock()
			}
			return safefile.Facts{SHA256: "aa"}
		}
		e.HandleAccess(ev(100, c.img, desktopBait, 1))
		savedWhere(t, f, func(a *alerts.Alert) bool { return a.Process.SHA256 != "" })
		mu.Lock()
		got := max
		mu.Unlock()
		if got != c.max {
			t.Errorf("%s: fingerprinted up to %d, want %d", c.name, got, c.max)
		}
	}
}

// The popup says where the program was downloaded from when its mark can
// be read (only the mark) within originWait; when it can't, the popup
// isn't kept waiting.
func TestPopupGetsTheDownloadMarkQuickly(t *testing.T) {
	img := `C:\Users\bob\Downloads\FreeRobux.exe`
	zone := []byte("[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://evil.example/FreeRobux.exe\r\n")
	e, f := setup("balanced")
	f.examine = func(p string, o safefile.Options) safefile.Facts {
		if o.ZoneOnly && p == img {
			return safefile.Facts{Zone: zone}
		}
		return safefile.Facts{}
	}
	e.HandleAccess(ev(100, img, desktopBait, 1))
	if len(f.shownOrigin) != 1 || f.shownOrigin[0] == nil || !strings.Contains(f.shownOrigin[0].URL, "evil.example") {
		t.Fatalf("popup's origin: %+v", f.shownOrigin)
	}
	// Stuck: the popup goes out within about originWait, without it.
	e2, f2 := setup("balanced")
	stuck := make(chan struct{})
	defer close(stuck)
	f2.examine = func(p string, o safefile.Options) safefile.Facts {
		if o.ZoneOnly {
			<-stuck
		}
		return safefile.Facts{}
	}
	start := time.Now()
	e2.HandleAccess(ev(100, img, desktopBait, 1))
	if d := time.Since(start); d > originWait+time.Second || len(f2.desktop) != 1 || f2.shownOrigin[0] != nil {
		t.Fatalf("stuck mark: popup after %v, %v %+v", d, f2.desktop, f2.shownOrigin)
	}
}

func TestFingerprintSavedAfterAlert(t *testing.T) {
	e, f := setup("balanced")
	img := `C:\Users\bob\AppData\Local\Temp\mytool.exe`
	f.images[100] = img
	f.hashes[img] = "ab12"
	e.HandleAccess(ev(100, img, desktopBait, 1))
	a := savedWhere(t, f, func(a *alerts.Alert) bool { return a.Process.SHA256 != "" })
	if a.Process.SHA256 != "ab12" {
		t.Fatalf("fingerprint %q", a.Process.SHA256)
	}
}

// The program's own file is fingerprinted after the alert without checking
// its signature again; one that couldn't be checked before (too big) is
// checked then, and a signed one is shown signed (and trusted by its
// publisher), its verdict kept.
func TestSignatureCheckedAfterTheAlert(t *testing.T) {
	e, f := setup("balanced")
	img := `C:\Users\bob\AppData\Local\Programs\Big\big.exe`
	f.images[100] = img
	f.sigs[img] = provenance.Result{Unknown: true, Unchecked: provenance.UncheckedBig, Error: "not checked: too big to check before the alert"}
	var mu sync.Mutex
	var resigned bool
	f.examine = func(p string, o safefile.Options) safefile.Facts {
		if p != img {
			return safefile.Facts{}
		}
		mu.Lock()
		defer mu.Unlock()
		if o.NoHash {
			return safefile.Facts{Signature: &provenance.Result{Signed: true, Valid: true, Signer: "Big Games Ltd"}}
		}
		if !o.NoSignature && !o.ZoneOnly { // (the popup's download mark: nothing else read)
			resigned = true
		}
		return safefile.Facts{SHA256: "bb"}
	}
	e.HandleAccess(ev(100, img, desktopBait, 1))
	a := savedWhere(t, f, func(a *alerts.Alert) bool { return a.Process.Signature.Valid })
	mu.Lock()
	defer mu.Unlock()
	if a.Tier != config.TierCritical || a.Process.Signature.Signer != "Big Games Ltd" || !a.Process.TooBig || resigned {
		t.Fatalf("tier %s signature %+v, signature checked again with the fingerprint: %v", a.Tier, a.Process.Signature, resigned)
	}
}

// Where the genuine app installs (the decoy's owner, in your own folders)
// but its signature check was too slow: held frozen while it's checked with
// ownerCheck, then judged on what that finds. Its place alone never lets it
// go (a fake padded to be slow there).
func TestOwnerSlowHeldWhileChecked(t *testing.T) {
	installed := `C:\Users\bob\AppData\Local\Discord\app-1.0.9172\Discord.exe`
	slow := provenance.Result{Unknown: true, Unchecked: provenance.UncheckedSlow, Error: "not checked: checking it took too long"}
	for _, c := range []struct {
		name    string
		long    provenance.Result
		tier    config.Tier
		resumed bool
		retired bool
	}{
		{"genuine", provenance.Result{Signed: true, Valid: true, Signer: "Discord Inc."}, config.TierWarn, true, true},
		{"a fake there", provenance.Result{}, config.TierCritical, false, false},
		{"still not checked", slow, config.TierCritical, false, false},
	} {
		e, f := setup("balanced")
		f.images[300] = installed
		f.sigs[installed] = slow
		f.longSigs[installed] = c.long
		e.HandleAccess(ev(300, installed, discordBait, 1))
		a := only(f)
		f.mu.Lock()
		long := append([]time.Duration(nil), f.longChecks...)
		f.mu.Unlock()
		if a == nil || a.Tier != c.tier || (len(f.resumed) > 0) != c.resumed || (len(f.retired) > 0) != c.retired || len(f.suspended) == 0 {
			t.Errorf("%s: %+v resumed %v retired %v suspended %v", c.name, a, f.resumed, f.retired, f.suspended)
		}
		if len(long) != 1 || long[0] != ownerCheck {
			t.Errorf("%s: long checks %v", c.name, long)
		}
	}
	// The instant path holds it too (no pass for its place).
	e, f := setup("balanced")
	f.images[300] = installed
	f.sigs[installed] = slow
	if ok, why := e.DecideInstantOpWhy(300, discordBait, detect.OpRead); !ok || !strings.Contains(why, "held while ABA checks it") {
		t.Errorf("instant: %v %q", ok, why)
	}
}

// While the genuine app's place is held for a long check, what's frozen is
// on record as pending (a restart lets it go), and off it after. Where
// critical readers aren't frozen, it isn't either. At most maxLongHolds long
// checks at once: past that, no longer check (critical, as unchecked).
func TestOwnerHoldPendingLearningAndCap(t *testing.T) {
	installed := `C:\Users\bob\AppData\Local\Discord\app-1.0.9172\Discord.exe`
	slow := provenance.Result{Unknown: true, Unchecked: provenance.UncheckedSlow, Error: "not checked: checking it took too long"}
	genuine := provenance.Result{Signed: true, Valid: true, Signer: "Discord Inc."}

	e, f := setup("balanced")
	f.images[300] = installed
	f.sigs[installed], f.longSigs[installed] = slow, genuine
	e.HandleAccess(ev(300, installed, discordBait, 1))
	if len(f.pendingAtLong) != 1 || f.pendingAtLong[0] == 0 || len(f.state.Pending) != 0 {
		t.Fatalf("pending during the check %v, after %+v", f.pendingAtLong, f.state.Pending)
	}

	e2, f2 := setup("balanced")
	e2.mu.Lock()
	e2.cfg.Responses[config.TierCritical] = []config.Action{config.ActionBlockProgram}
	e2.mu.Unlock()
	f2.images[300] = installed
	f2.sigs[installed], f2.longSigs[installed] = slow, genuine
	e2.HandleAccess(ev(300, installed, discordBait, 1))
	if len(f2.suspended) != 0 || len(f2.longChecks) != 1 {
		t.Fatalf("critical readers not frozen: suspended %v, long checks %v", f2.suspended, f2.longChecks)
	}

	e3, f3 := setup("balanced")
	f3.images[300] = installed
	f3.sigs[installed], f3.longSigs[installed] = slow, genuine
	for i := 0; i < maxLongHolds; i++ {
		if _, ok := e3.longHold(); !ok {
			t.Fatal("no long hold free")
		}
	}
	e3.HandleAccess(ev(300, installed, discordBait, 1))
	if a := only(f3); a == nil || a.Tier != config.TierCritical || len(f3.longChecks) != 0 {
		t.Fatalf("past the cap: %+v, long checks %v", a, f3.longChecks)
	}
}

// The DLLs from a signed program's folder are checked with the long budget
// while one is free, the quick one past the cap.
func TestSideLoadBudget(t *testing.T) {
	img := `C:\Users\bob\Downloads\Setup\VendorUpdater.exe`
	e, f := setup("balanced")
	signed(f, img, "Vendor Inc")
	e.HandleAccess(ev(100, img, desktopBait, 1))
	e2, f2 := setup("balanced")
	signed(f2, img, "Vendor Inc")
	for i := 0; i < maxLongHolds; i++ {
		e2.longHold()
	}
	e2.HandleAccess(ev(100, img, desktopBait, 1))
	if len(f.sideBudgets) != 1 || f.sideBudgets[0] != sideLoadLong || len(f2.sideBudgets) != 1 || f2.sideBudgets[0] != sideLoadQuick {
		t.Fatalf("budgets %v, past the cap %v", f.sideBudgets, f2.sideBudgets)
	}
}
