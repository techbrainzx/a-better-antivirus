package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

const (
	deskChrome = `C:\Program Files\Google\Chrome\Application\chrome.exe`
	deskLoader = `C:\Users\bob\AppData\Local\Temp\upd.exe`
	deskExp    = `C:\Windows\explorer.exe`
	deskTool   = `C:\Program Files\Contoso\desks.exe`
)

func deskSetup(preset string) (*Engine, *fakeOps) {
	e, f := setup(preset)
	f.sigs[deskChrome] = provenance.Result{Signed: true, Valid: true, Signer: "Google LLC"}
	f.sigs[deskExp] = provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows"}
	f.sigs[deskTool] = provenance.Result{Signed: true, Valid: true, Signer: "Contoso Ltd"}
	f.images[300], f.images[100] = deskChrome, deskLoader
	// What the system says of each process's desktop: the hidden one
	// unless a test puts it on the one you see.
	f.onDefault = map[uint32]bool{}
	e.OnHiddenDesktop = func(pid uint32, desk string) bool {
		return !f.onDefault[pid] && desk == `WinSta0\hd_6f1a`
	}
	return e, f
}

func hidden(placer string, sure bool, mod func(d *detect.Desk)) *detect.Access {
	d := &detect.Desk{Desktop: `WinSta0\hd_6f1a`, App: "Chrome", AppImage: deskChrome, AppPIDs: []uint32{300},
		Opened:    []string{"the web page https://mail.example.com/", `a profile folder: C:\Users\bob\AppData\Local\Temp\cp`},
		PlacerPID: 100, PlacerCreated: 1, PlacerImage: placer, Sure: sure,
		Reasons: []string{"it ran a hidden copy of Chrome on an invisible desktop (WinSta0\\hd_6f1a): …", "put there by " + placer}}
	if mod != nil {
		mod(d)
	}
	return &detect.Access{Time: time.Now(), Op: detect.OpDesktop, PID: 300, Created: 1, Image: deskChrome, Desk: d}
}

// The stand-in's case: an unsigned loader in Temp ran Chrome on a desktop
// of its own. Both are frozen; the loader is shown and cut off, never
// Chrome's program (that would cut the person's own Chrome).
func TestHiddenDesktopFrozen(t *testing.T) {
	e, f := deskSetup("balanced")
	e.HandleAccess(hidden(deskLoader, true, nil))
	a := only(f)
	if a == nil || a.Kind != alerts.KindDesktop || a.Tier != config.TierCritical {
		t.Fatalf("alert: %+v", a)
	}
	if a.Process == nil || a.Process.Image != deskLoader || a.Process.PID != 100 {
		t.Fatalf("want the loader shown: %+v", a.Process)
	}
	if !hasPID(f.suspended, 100) || !hasPID(f.suspended, 300) || !a.Did(config.ActionFreeze) {
		t.Fatalf("want loader and Chrome frozen: %v %+v", f.suspended, a.Actions)
	}
	if len(f.blocked) != 1 || f.blocked[0] != deskLoader {
		t.Fatalf("want only the loader cut off: %v", f.blocked)
	}
	if !strings.HasPrefix(a.Title, "Hidden remote control stopped: upd.exe ran a hidden copy of Chrome") {
		t.Fatalf("title %q", a.Title)
	}
	if !strings.Contains(a.Summary, "It ran a hidden copy of Chrome on an invisible desktop. Launch arguments included the web page https://mail.example.com/") {
		t.Fatalf("summary %q", a.Summary)
	}
	r := strings.Join(a.Verdict.Reasons, "|")
	if !strings.Contains(r, "Chrome launch arguments included the web page https://mail.example.com/, a profile folder") || !strings.Contains(r, "Chrome started from "+deskChrome) {
		t.Fatalf("reasons: %s", r)
	}
	if len(a.Baits) != 1 || a.Baits[0].ID != DeskTrap || a.Baits[0].Access != "desktop" {
		t.Fatalf("baits: %+v", a.Baits)
	}
	if !alerts.Trustable(a) {
		t.Fatal("It's mine not offered")
	}

	// Explorer put on the same desktop next joins the alert, frozen too.
	f.images[400] = deskExp
	e.HandleAccess(hidden(deskLoader, true, func(d *detect.Desk) {
		d.App, d.AppImage, d.AppPIDs, d.Opened = "Explorer", deskExp, []uint32{400}, nil
	}))
	if len(f.saved) != 1 {
		t.Fatalf("want one alert, got %d", len(f.saved))
	}
	if a := only(f); len(a.Baits) != 2 || !hasPID(f.suspended, 400) || !strings.Contains(strings.Join(a.Verdict.Reasons, "|"), "it also ran Explorer there") {
		t.Fatalf("join: %+v %v", a.Baits, f.suspended)
	}
}

// Code inside the Explorer you see did it: Explorer is never frozen or cut
// off, the hidden Chrome is.
func TestHiddenDesktopInsideExplorer(t *testing.T) {
	e, f := deskSetup("balanced")
	f.images[100] = deskExp
	e.HandleAccess(hidden(deskExp, true, func(d *detect.Desk) { d.Inside = true }))
	a := only(f)
	if a == nil || a.Tier != config.TierCritical {
		t.Fatalf("%+v", a)
	}
	if hasPID(f.suspended, 100) || !hasPID(f.suspended, 300) {
		t.Fatalf("frozen: %v", f.suspended)
	}
	if len(f.blocked) != 0 {
		t.Fatalf("cut off: %v", f.blocked)
	}
	if a.Process == nil || a.Process.Image != deskChrome || !strings.HasPrefix(a.Title, "Hidden remote control stopped: Something ran") {
		t.Fatalf("%+v %q", a.Process, a.Title)
	}
}

// A signed program ABA doesn't know: told, never frozen, even on Strict.
func TestHiddenDesktopSignedToldOnly(t *testing.T) {
	e, f := deskSetup("strict")
	f.images[100] = deskTool
	e.HandleAccess(hidden(deskTool, false, nil))
	a := only(f)
	if a == nil || a.Tier != config.TierWarn || len(f.suspended) != 0 || len(f.blocked) != 0 || len(a.Actions) != 0 {
		t.Fatalf("%+v %v %v", a, f.suspended, f.blocked)
	}
	if a.Title != "desks.exe ran Chrome on an invisible desktop" {
		t.Fatalf("title %q", a.Title)
	}
}

// "It's mine" made a rule for the trap and that program: nothing more.
func TestHiddenDesktopTrusted(t *testing.T) {
	e, f := deskSetup("balanced")
	e.mu.Lock()
	cfg := *e.cfg
	e.mu.Unlock()
	cfg.Ignore = append(cfg.Ignore, config.IgnoreRule{Path: deskTool, Signer: "Contoso Ltd", Baits: []string{DeskTrap}})
	e.Configure(&cfg, f.state)
	f.images[100] = deskTool
	e.HandleAccess(hidden(deskTool, false, nil))
	if len(f.saved) != 0 {
		t.Fatalf("alerted: %+v", only(f))
	}
}

// What put it there has exited: its running copies (an unsigned program
// in your folders) are frozen and its file cut off; the hidden app is
// frozen.
func TestHiddenDesktopPlacerExited(t *testing.T) {
	e, f := deskSetup("balanced")
	f.gone[100] = true
	f.running[deskLoader] = []uint32{150}
	f.images[150] = deskLoader
	e.HandleAccess(hidden(deskLoader, true, func(d *detect.Desk) { d.PlacerExited = true }))
	a := only(f)
	if a == nil || a.Process == nil || !a.Process.Exited || a.Process.PID != 0 {
		t.Fatalf("%+v", a)
	}
	if !hasPID(f.suspended, 150) || !hasPID(f.suspended, 300) || hasPID(f.suspended, 100) {
		t.Fatalf("frozen: %v", f.suspended)
	}
	if len(f.blocked) != 1 || f.blocked[0] != deskLoader {
		t.Fatalf("cut off: %v", f.blocked)
	}
}

// ABA itself (a program its service started and registered, own.go) never
// alerts. (Round 3: by its process, never because its file is ABA's.)
func TestHiddenDesktopSelf(t *testing.T) {
	e, f := deskSetup("balanced")
	f.images[100] = `C:\Program Files\ABA\aba.exe`
	e.RegisterOwn(100, f.CreateTime(100))
	e.HandleAccess(hidden(`C:\Program Files\ABA\aba.exe`, true, nil))
	if len(f.saved) != 0 || len(f.suspended) != 0 {
		t.Fatalf("%v %v", f.saved, f.suspended)
	}
}

// The Explorer you see is never frozen, even named as the hidden app's;
// only the one the system confirms is on the hidden desktop is.
func TestHiddenDesktopVisibleExplorerNeverFrozen(t *testing.T) {
	e, f := deskSetup("balanced")
	f.images[400], f.images[401] = deskExp, deskExp
	f.onDefault[401] = true
	e.HandleAccess(hidden(deskLoader, true, func(d *detect.Desk) {
		d.App, d.AppImage, d.AppPIDs, d.Opened = "Explorer", deskExp, []uint32{400, 401}, nil
	}))
	if !hasPID(f.suspended, 400) || hasPID(f.suspended, 401) || !hasPID(f.suspended, 100) {
		t.Fatalf("frozen: %v", f.suspended)
	}

	// Nothing to confirm it with: never.
	e, f = deskSetup("balanced")
	e.OnHiddenDesktop = nil
	f.images[400] = deskExp
	e.HandleAccess(hidden(deskLoader, true, func(d *detect.Desk) {
		d.App, d.AppImage, d.AppPIDs, d.Opened = "Explorer", deskExp, []uint32{400}, nil
	}))
	if hasPID(f.suspended, 400) {
		t.Fatalf("frozen without a look: %v", f.suspended)
	}

	// The PID is another program by now: not this way either.
	e, f = deskSetup("balanced")
	f.images[400] = `C:\Windows\System32\svchost.exe`
	e.HandleAccess(hidden(deskLoader, true, func(d *detect.Desk) {
		d.App, d.AppImage, d.AppPIDs, d.Opened = "Explorer", deskExp, []uint32{400}, nil
	}))
	if hasPID(f.suspended, 400) {
		t.Fatalf("frozen a reused PID: %v", f.suspended)
	}
}

// A browser kept running (a debugging port only: it may be your own window)
// stays out of the freeze of what started it, its helpers too; the starter
// and its other children are frozen. (macOS VM pass 2026-12-09: freezing the
// starter's tree froze the Chrome it had started.)
func TestHiddenDesktopKeptBrowserNotInItsStartersFreeze(t *testing.T) {
	e, f := deskSetup("balanced")
	f.children = map[uint32][]uint32{100: {300, 101}, 300: {301, 302}}
	f.parents[301] = []procinfo.Ancestor{{PID: 300}, {PID: 100}}
	f.parents[302] = []procinfo.Ancestor{{PID: 300}, {PID: 100}}
	f.parents[300] = []procinfo.Ancestor{{PID: 100}}
	f.parents[101] = []procinfo.Ancestor{{PID: 100}}
	e.HandleAccess(hidden(deskLoader, true, func(d *detect.Desk) { d.Keep = true }))
	a := only(f)
	if a == nil || !a.Did(config.ActionFreeze) {
		t.Fatalf("alert: %+v", a)
	}
	for _, p := range []uint32{300, 301, 302} {
		if hasPID(f.suspended, p) {
			t.Errorf("the kept browser's process %d was frozen: %v", p, f.suspended)
		}
	}
	if !hasPID(f.suspended, 100) || !hasPID(f.suspended, 101) {
		t.Errorf("want the starter and its other child frozen: %v", f.suspended)
	}
}
