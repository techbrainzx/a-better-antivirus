package engine

// Untrusted folders in the engine (untrusted.go, docs/untrusted-folders.md),
// with the real-data tests' fake system: real data read with "Protect my
// real data" off, going online while the folder's internet is blocked,
// adding something that starts by itself. Runs on every system.

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// untrustedEngine: "Protect my real data" off, the downloaded game's folder
// marked untrusted.
func untrustedEngine(t *testing.T) (*Engine, *realOps, string) {
	t.Helper()
	ops := newRealOps()
	e := New(ops, 1)
	cfg := config.Default()
	cfg.User = realUser()
	cfg.RealDataGuard = false
	dir := filepath.Dir(downloaded())
	cfg.Untrusted = []config.UntrustedFolder{{Path: dir}}
	e.Configure(cfg, config.NewState())
	if !e.UntrustedOn() {
		t.Fatal("untrusted folders not on")
	}
	return e, ops, dir
}

func onlyAlert(t *testing.T, ops *realOps) *alerts.Alert {
	t.Helper()
	as := ops.alerts()
	if len(as) != 1 {
		t.Fatalf("%d alerts: %s; calls %v", len(as), alertWords(as), ops.calls)
	}
	return as[0]
}

// The real-data guard is always on for an untrusted program.
func TestUntrustedRealReadWithTheSwitchOff(t *testing.T) {
	e, ops, dir := untrustedEngine(t)
	const pid = 525201
	ops.images[pid] = downloaded()
	e.HandleRealRead(chromeRead(t, pid, ops.images[pid]))
	if !ops.frozen(pid) {
		t.Fatalf("not frozen; calls %v", ops.calls)
	}
	a := onlyAlert(t, ops)
	if a.Tier != config.TierCritical || a.Verdict.Untrusted == nil || a.Verdict.Untrusted.Folder != dir {
		t.Fatalf("verdict %+v", a.Verdict)
	}
	if r := a.Verdict.Reasons[0]; !strings.Contains(r, "marked untrusted") || strings.Contains(r, "Protect my real data is on") {
		t.Errorf("reason %q", r)
	}
	// Anyone else's read with the switch off: untouched, as before.
	e2, ops2, _ := realEngine(t, false)
	ops2.images[pid] = downloaded()
	e2.HandleRealRead(chromeRead(t, pid, ops2.images[pid]))
	if len(ops2.alerts()) != 0 || ops2.frozen(pid) {
		t.Fatal("a read with the switch off and nothing marked was stopped")
	}
}

// Going online while its folder's internet is blocked (through a system
// tool it started): frozen, said as such; anyone else's connection isn't
// the engine's business.
func TestUntrustedWentOnline(t *testing.T) {
	e, ops, dir := untrustedEngine(t)
	const pid = 525202
	ops.images[pid] = downloaded()
	e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpOnline, PID: pid, Image: ops.images[pid],
		Online: &detect.Online{Remote: "203.0.113.9:443", Proto: "tcp", Through: "powershell.exe"}})
	if !ops.frozen(pid) {
		t.Fatalf("not frozen; calls %v", ops.calls)
	}
	a := onlyAlert(t, ops)
	if a.Kind != alerts.KindOnline || a.Tier != config.TierCritical || a.Verdict.Untrusted == nil || a.Verdict.Untrusted.Folder != dir {
		t.Fatalf("alert %s %s %+v", a.Kind, a.Tier, a.Verdict)
	}
	if len(a.Baits) != 1 || a.Baits[0].Name != "through powershell.exe" || a.Baits[0].Path != "203.0.113.9:443" {
		t.Errorf("hit %+v", a.Baits)
	}
	if want := "through powershell.exe"; !strings.Contains(a.Title, want) || !strings.Contains(a.Title, "untrusted") {
		t.Errorf("title %q", a.Title)
	}
	// A program from elsewhere: nothing.
	const other = 525203
	ops.images[other] = filepath.Join(realUser().Downloads, "elsewhere", "tool")
	e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpOnline, PID: other, Image: ops.images[other], Online: &detect.Online{Remote: "203.0.113.9:443"}})
	if ops.frozen(other) || len(ops.alerts()) != 1 {
		t.Fatal("a program from elsewhere was stopped for going online")
	}
}

// Adding something that starts by itself: frozen, and the entry (switched
// off by the service) is in the catch, to remove.
func TestUntrustedAddedAutostart(t *testing.T) {
	e, ops, _ := untrustedEngine(t)
	const pid = 525204
	ops.images[pid] = downloaded()
	e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpAutostart, PID: pid, Image: ops.images[pid],
		Autostart: &detect.Autostart{ID: "run-hkcu-gamehelper", Kind: "run", Name: "GameHelper", Where: `HKCU\...\Run`, Command: ops.images[pid] + " --silent", Off: true}})
	if !ops.frozen(pid) {
		t.Fatalf("not frozen; calls %v", ops.calls)
	}
	a := onlyAlert(t, ops)
	if a.Kind != alerts.KindAutostart || a.Startup == nil || a.Startup.ID != "run-hkcu-gamehelper" || !a.Startup.Off {
		t.Fatalf("alert %s %+v", a.Kind, a.Startup)
	}
	if !a.Did(config.ActionPutBack) || !a.Did(config.ActionFreeze) {
		t.Errorf("actions %+v", a.Actions)
	}
}

// Nothing marked: the engine asks nothing about it.
func TestUntrustedOffAsksNothing(t *testing.T) {
	e, ops, _ := realEngine(t, false)
	if e.UntrustedOn() {
		t.Fatal("on with nothing marked")
	}
	const pid = 525205
	ops.images[pid] = downloaded()
	e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpOnline, PID: pid, Image: ops.images[pid], Online: &detect.Online{Remote: "203.0.113.9:443"}})
	if len(ops.alerts()) != 0 || ops.frozen(pid) {
		t.Fatal("stopped with nothing marked")
	}
}

// A program from a marked folder is what a catch names, not a script
// outside the folder that happened to start it (the emulated PC's test
// script, C:\test\ut.ps1, was named: "ut.ps1 tried to make itself start
// with your PC, from a folder you marked untrusted"). A script inside the
// folder still is.
func TestUntrustedNamesNoScriptOutsideTheFolder(t *testing.T) {
	dir := filepath.Dir(downloaded())
	u := &classify.UntrustedMark{Folder: dir, From: downloaded()}
	out := &alerts.Hosted{Kind: "script", Path: filepath.Join(filepath.Dir(dir), "lab", "ut.ps1")}
	in := &alerts.Hosted{Kind: "script", Path: filepath.Join(dir, "start.bat")}
	if untrustedScriptOK(u, out) {
		t.Error("a script outside the marked folder named")
	}
	if !untrustedScriptOK(u, in) || !untrustedScriptOK(nil, out) {
		t.Error("a script in the folder, or any script when nothing's marked, should be named")
	}
}

// A system tool a marked program ran, caught going online as it ended (so
// it couldn't be frozen: "process is terminating"), loses its own internet
// only: the system's curl was blocked for everyone (emulated PC 12-10: a
// plain curl in a normal Command Prompt failed after it).
func TestUntrustedSystemToolNeverBlockedForEveryone(t *testing.T) {
	e, ops, dir := untrustedEngine(t)
	ops.noFreeze = true
	const pid = 525210
	img, sig := "/usr/bin/curl", provenance.Result{Signed: true, Valid: true, Signer: "Software Signing"}
	if runtime.GOOS == "windows" {
		img, sig = `C:\Windows\System32\curl.exe`, provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows"}
	}
	if runtime.GOOS == "linux" {
		// (The system's own tool, whichever it has: a slim system, the
		// Linux test image, comes without curl.)
		img = ""
		for _, c := range []string{"/usr/bin/curl", "/usr/bin/wget", "/usr/bin/tar"} {
			if _, err := os.Stat(c); err == nil {
				img = c
				break
			}
		}
		if img == "" {
			t.Skip("no system tool here")
		}
	}
	ops.images[pid], ops.sigs[img] = img, sig
	e.UntrustedMarked = func(p uint32) (string, string, bool) {
		if p == pid {
			return dir, downloaded(), true
		}
		return "", "", false
	}
	e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpOnline, PID: pid, Image: img,
		Online: &detect.Online{Remote: "203.0.113.9:80", Proto: "tcp"}})
	a := onlyAlert(t, ops)
	if a.Verdict.Untrusted == nil {
		t.Fatalf("not an untrusted catch: %+v", a.Verdict)
	}
	ops.mu.Lock()
	blocked := append([]string(nil), ops.blocked...)
	ops.mu.Unlock()
	for _, b := range blocked {
		if b == img {
			t.Fatalf("the system's %s blocked for everyone; actions %+v", img, a.Actions)
		}
	}
}
