package engine

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/hosted"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
)

const rundll32 = `C:\Windows\System32\rundll32.exe`

// savedWhere waits for an alert saved with ok(it).
func savedWhere(t *testing.T, f *fakeOps, ok func(a *alerts.Alert) bool) *alerts.Alert {
	t.Helper()
	for i := 0; i < 500; i++ {
		f.mu.Lock()
		for _, a := range f.saved {
			if a.Process != nil && ok(a) {
				f.mu.Unlock()
				return a
			}
		}
		f.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no such alert saved")
	return nil
}

func withModules(a *alerts.Alert) bool { return a.Process.Modules != nil }

// A caught rundll32: the alert goes out with what its command line says
// (no file looked at); afterwards the DLL is found, fingerprinted and
// checked like the program itself, and while it's frozen the add-ons that
// aren't Windows' own (nor Microsoft's) are listed, unsigned first, with
// who signed what started it.
func TestHostProgramPayloadAndModules(t *testing.T) {
	e, f := setup("balanced")
	dll := `C:\Users\bob\Downloads\scan 2\evil.dll`
	other := `C:\Users\bob\Downloads\scan 2\zlib1.dll`
	scanner := `C:\Program Files\ESET\ESET Security\ecmds.exe`
	vendorDLL := `C:\Program Files\ESET\ESET Security\eamsi.dll`
	office := `C:\Program Files\Microsoft Office\root\Office16\mso.dll`
	f.images[100] = rundll32
	f.sigs[rundll32] = provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows", Catalog: true}
	f.sigs[scanner] = provenance.Result{Signed: true, Valid: true, Signer: "ESET, spol. s r.o."}
	f.sigs[vendorDLL] = provenance.Result{Signed: true, Valid: true, Signer: "ESET, spol. s r.o."}
	f.sigs[office] = provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Corporation"}
	f.hashes[dll] = "aa11"
	f.hashes[other] = "bb22"
	f.modules = []string{rundll32, `C:\Windows\System32\ntdll.dll`, dll, vendorDLL, office, other, `\Device\Mup\evil\share\x.dll`,
		`C:\Windows\WinSxS\amd64_microsoft.windows.common-controls_6595b64144ccf1df_6.0.1_none\comctl32.dll`}
	f.forensics = func(pid uint32, p *alerts.Process) {
		p.CommandLine = `rundll32.exe evil.dll,Start`
		p.Hosted = &alerts.Hosted{Kind: "dll", Path: "evil.dll", Entry: "Start", Unchecked: true, Cwd: filepath.Dir(dll), UserSID: "S-1-5-21-1"}
		p.Parents = []procinfo.Parent{{PID: 50, Image: scanner}, {PID: 4, Image: `C:\Windows\explorer.exe`}}
	}
	var asked []string
	f.resolve = func(image, cmd, cwd, sid string) *hosted.Target {
		asked = append(asked, cmd, cwd, sid)
		return &hosted.Target{Kind: "dll", Path: dll, Entry: "Start"}
	}
	f.examine = func(p string, o safefile.Options) safefile.Facts {
		if strings.HasPrefix(p, `\Device\`) {
			return safefile.Facts{Skip: safefile.SkipRemote}
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		sig := f.sigs[p]
		return safefile.Facts{SHA256: f.hashes[p], Signature: &sig}
	}
	e.HandleAccess(ev(100, rundll32, desktopBait, 1))
	// (As it went out: the look at the DLL, in the background, may have
	// saved its findings over it already.)
	f.mu.Lock()
	var first *alerts.Alert
	for _, a := range f.firstSaved {
		first = a
	}
	n := len(f.firstSaved)
	f.mu.Unlock()
	if n != 1 || first.Process == nil {
		t.Fatalf("%d alerts saved, want 1", n)
	}
	if first.Process.Hosted == nil || !first.Process.Hosted.Unchecked {
		t.Fatalf("the alert went out with %+v; want the command line's word, unchecked", first.Process.Hosted)
	}
	a := savedWhere(t, f, withModules)
	p := a.Process
	if h := p.Hosted; h.Path != dll || h.SHA256 != "aa11" || h.Signature == nil || h.Signature.Valid || h.Unchecked || h.Bait != "" {
		t.Fatalf("hosted = %+v", h)
	}
	if len(asked) != 3 || asked[1] != filepath.Dir(dll) || asked[2] != "S-1-5-21-1" {
		t.Errorf("resolved with %q", asked)
	}
	var got []string
	for _, m := range p.Modules {
		got = append(got, m.Path+"|"+m.Skip)
	}
	want := []string{other + "|", `\Device\Mup\evil\share\x.dll|` + safefile.SkipRemote, vendorDLL + "|"}
	if strings.Join(got, ";") != strings.Join(want, ";") {
		t.Fatalf("modules = %q\nwant %q", got, want)
	}
	if p.Parents[0].Signer != "ESET, spol. s r.o." {
		t.Errorf("parents = %+v", p.Parents)
	}
	if l := alerts.SecurityLines(p); len(l) != 1 {
		t.Errorf("security lines = %q", l)
	}
}

// What a host program was told to run that is one of ABA's baits (by its
// file, whatever the name) is named, never read.
func TestHostProgramPayloadIsABait(t *testing.T) {
	e, f := setup("balanced")
	f.images[100] = rundll32
	f.sigs[rundll32] = provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows"}
	link := `C:\Users\bob\Downloads\notabait.dll`
	f.forensics = func(pid uint32, p *alerts.Process) {
		p.Hosted = &alerts.Hosted{Kind: "dll", Path: link, Entry: "Start", Unchecked: true}
	}
	f.resolve = func(image, cmd, cwd, sid string) *hosted.Target {
		return &hosted.Target{Kind: "dll", Path: link, Entry: "Start"}
	}
	f.examine = func(p string, o safefile.Options) safefile.Facts {
		if p == link {
			return safefile.Facts{ID: "x", Bait: "desktop-passwords"}
		}
		return safefile.Facts{}
	}
	e.HandleAccess(ev(100, rundll32, desktopBait, 1))
	a := savedWhere(t, f, func(a *alerts.Alert) bool { return a.Process.Hosted != nil && !a.Process.Hosted.Unchecked })
	if h := a.Process.Hosted; h.Bait != "desktop-passwords" || h.SHA256 != "" || h.Signature != nil || h.Origin != nil {
		t.Fatalf("hosted = %+v", h)
	}
	if !strings.Contains(a.Process.Hosted.Line(nil), "one of ABA's baits") {
		t.Errorf("line = %q", a.Process.Hosted.Line(nil))
	}
}

// A file the caught program holds (an oplock it never lets go of, frozen)
// or anything else that hangs can't hold up the alert, the popup, the lock
// on the frozen program or the kill that waits for the background check: the look
// is abandoned and the rest goes on.
func TestStuckLookCantBlockAlertHoldOrKill(t *testing.T) {
	e, f := setup("balanced")
	e.detailsWait, e.stepWait = 300*time.Millisecond, 100*time.Millisecond
	e.mu.Lock()
	e.cfg.Responses[config.TierCritical] = append(e.cfg.Responses[config.TierCritical], config.ActionKill)
	e.mu.Unlock()
	stuck := make(chan struct{}) // never closed: every look hangs
	defer close(stuck)
	f.images[100] = rundll32
	f.sigs[rundll32] = provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows"}
	f.modules = []string{`C:\Users\bob\x.dll`}
	f.forensics = func(pid uint32, p *alerts.Process) {
		p.Hosted = &alerts.Hosted{Kind: "dll", Path: `C:\Users\bob\held.dll`, Entry: "S", Unchecked: true}
		p.Parents = []procinfo.Parent{{PID: 50, Image: `C:\Users\bob\held.exe`}}
	}
	f.resolve = func(image, cmd, cwd, sid string) *hosted.Target {
		<-stuck
		return nil
	}
	f.examine = func(p string, o safefile.Options) safefile.Facts {
		<-stuck
		return safefile.Facts{}
	}
	start := time.Now()
	e.HandleAccess(ev(100, rundll32, desktopBait, 1))
	// (The popup waits at most originWait for the program's download mark
	// alone: nothing longer, nothing else.)
	if d := time.Since(start); d > originWait+200*time.Millisecond {
		t.Fatalf("handling the catch took %v: something looked at a file before the alert", d)
	}
	if a := only(f); a == nil || len(f.desktop) != 1 || len(f.held) == 0 {
		t.Fatalf("alert %v, popup %v, held %v: all due before any file is looked at", a, f.desktop, f.held)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		f.mu.Lock()
		n := len(f.killed)
		f.mu.Unlock()
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the kill after the background check never came: a stuck look held it up")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Many add-ons: the list stops at alerts.MaxModules and counts the rest.
func TestModulesCapped(t *testing.T) {
	e, f := setup("balanced")
	img := `C:\Users\bob\AppData\Local\Temp\x\stealer.exe`
	f.images[100] = img
	for i := 0; i < alerts.MaxModules+7; i++ {
		f.modules = append(f.modules, filepath.Join(`C:\Users\bob\AppData\Local\Temp\x`, "m"+string(rune('a'+i%26))+string(rune('a'+i/26))+".dll"))
	}
	e.HandleAccess(ev(100, img, desktopBait, 1))
	a := savedWhere(t, f, withModules)
	if len(a.Process.Modules) != alerts.MaxModules || a.Process.ModulesMore != 7 {
		t.Fatalf("modules %d, more %d", len(a.Process.Modules), a.Process.ModulesMore)
	}
}

// A payload the search didn't find because a link is in the way is reported
// as reached through a link, not as gone.
func TestHostProgramPayloadThroughALink(t *testing.T) {
	e, f := setup("balanced")
	f.images[100] = rundll32
	f.sigs[rundll32] = provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows"}
	p := `C:\Users\bob\Downloads\j\x.dll`
	f.forensics = func(pid uint32, pr *alerts.Process) {
		pr.Hosted = &alerts.Hosted{Kind: "dll", Path: p, Entry: "S", Unchecked: true}
	}
	f.resolve = func(image, cmd, cwd, sid string) *hosted.Target {
		return &hosted.Target{Kind: "dll", Path: p, Entry: "S", Missing: true}
	}
	f.examine = func(path string, o safefile.Options) safefile.Facts { return safefile.Facts{Skip: safefile.SkipLink} }
	e.HandleAccess(ev(100, rundll32, desktopBait, 1))
	a := savedWhere(t, f, func(a *alerts.Alert) bool { return a.Process.Hosted != nil && !a.Process.Hosted.Unchecked })
	if h := a.Process.Hosted; h.Missing || h.Skip != safefile.SkipLink || !strings.Contains(h.Line(nil), "through a link") {
		t.Fatalf("hosted = %+v, line %q", h, h.Line(nil))
	}
}

// The DLL's download mark comes from the look's own handle (safefile reads
// the stream), and the baits' IDs from the safe ID (no link followed).
func TestPayloadZoneAndBaitIDs(t *testing.T) {
	e, f := setup("balanced")
	f.images[100] = rundll32
	f.sigs[rundll32] = provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows"}
	f.fileIDs = map[string]string{strings.ToLower(desktopBait): "0011"}
	dll := `C:\Users\bob\Downloads\x.dll`
	f.forensics = func(pid uint32, p *alerts.Process) {
		p.Hosted = &alerts.Hosted{Kind: "dll", Path: dll, Entry: "S", Unchecked: true}
	}
	f.resolve = func(image, cmd, cwd, sid string) *hosted.Target {
		return &hosted.Target{Kind: "dll", Path: dll, Entry: "S"}
	}
	var baitOf0011 string
	f.examine = func(p string, o safefile.Options) safefile.Facts {
		baitOf0011 = o.Bait("0011")
		return safefile.Facts{ID: "abcd", SHA256: "aa", Signature: &provenance.Result{},
			Zone: []byte("[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://lab.example/x.zip\r\n")}
	}
	e.HandleAccess(ev(100, rundll32, desktopBait, 1))
	a := savedWhere(t, f, func(a *alerts.Alert) bool { return a.Process.Hosted != nil && !a.Process.Hosted.Unchecked })
	if o := a.Process.Hosted.Origin; o == nil || o.URL != "https://lab.example/x.zip" {
		t.Fatalf("origin = %+v", o)
	}
	if baitOf0011 != "desktop-passwords" {
		t.Errorf("bait by ID = %q", baitOf0011)
	}
}

// A bare name the search couldn't finish with in time isn't called a place
// on another computer.
func TestResolveTimeoutBareName(t *testing.T) {
	e, f := setup("balanced")
	e.detailsWait, e.stepWait = 300*time.Millisecond, 100*time.Millisecond
	stuck := make(chan struct{})
	defer close(stuck)
	f.images[100] = rundll32
	f.sigs[rundll32] = provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows"}
	f.forensics = func(pid uint32, p *alerts.Process) {
		p.Hosted = &alerts.Hosted{Kind: "dll", Path: "helper.dll", Entry: "S", Unchecked: true}
	}
	f.resolve = func(image, cmd, cwd, sid string) *hosted.Target { <-stuck; return nil }
	e.HandleAccess(ev(100, rundll32, desktopBait, 1))
	a := savedWhere(t, f, func(a *alerts.Alert) bool { return a.Process.Hosted != nil && !a.Process.Hosted.Unchecked })
	if h := a.Process.Hosted; h.Remote || h.Skip != safefile.SkipSlow || strings.Contains(h.Line(nil), "another computer") {
		t.Fatalf("hosted = %+v, line %q", h, h.Line(nil))
	}
}

// A list of what it loaded that couldn't be finished says so.
func TestModulesIncomplete(t *testing.T) {
	e, f := setup("balanced")
	img := `C:\Users\bob\AppData\Local\Temp\x\stealer.exe`
	f.images[100] = img
	f.modules = []string{`C:\Users\bob\AppData\Local\Temp\x\a.dll`}
	f.modulesIncomplete = true
	e.HandleAccess(ev(100, img, desktopBait, 1))
	a := savedWhere(t, f, withModules)
	if !a.Process.ModulesIncomplete {
		t.Fatal("not marked incomplete")
	}
}
