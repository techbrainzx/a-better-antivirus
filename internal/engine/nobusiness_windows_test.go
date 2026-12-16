package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

// setupKinds is setup with each bait one of the catalog's, so each says
// what kind of secret it stands for: Chrome's saved passwords as a fake
// browser's (catalog "brave"), Discord's login, a wallet, your own files.
func setupKinds() (*Engine, *fakeOps) {
	e, f := setup("balanced")
	st := config.NewState()
	for id, p := range map[string]string{"desktop-passwords": desktopBait, "discord": discordBait, "aws": awsBait, "brave": chromeBait, "metamask": metamaskBait} {
		st.Baits[id] = &config.BaitState{ID: id, Name: id, Files: []config.BaitFile{{Path: p, Audit: true}}}
	}
	e.Configure(e.cfg, st)
	return e, f
}

// PC test 2026-12-14 (AgentTesla) and 2026-12-10 (Formbook): a stealer
// injected into a small signed Windows program (nslookup.exe, rasdial.exe in
// SysWOW64) opens a browser's saved passwords. Balanced now freezes it inside
// that very first open, and the alert is critical.
func TestInjectedWindowsProgramIsHeldAtItsFirstBait(t *testing.T) {
	for _, img := range []string{`C:\Windows\SysWOW64\nslookup.exe`, `C:\Windows\SysWOW64\rasdial.exe`} {
		e, f := setupKinds()
		signed(f, img, "Microsoft Windows")
		f.images[3100] = img
		ok, why := e.DecideInstantWhy(3100, chromeBait)
		if !ok || !strings.Contains(why, "critical") {
			t.Fatalf("%s opening Chrome's saved passwords: let through (%s)", img, why)
		}
		e.HandleOpen(3100, chromeBait, time.Now(), []uint32{3100})
		a := criticalFor(f, 3100)
		if a == nil || !a.Did(config.ActionFreeze) || len(f.resumed) != 0 {
			t.Fatalf("%s: alerts %+v, resumed %v", img, f.saved, f.resumed)
		}
		if !strings.Contains(a.Summary+strings.Join(a.Verdict.Reasons, " "), "part of Windows, but it opened") {
			t.Errorf("%s: the alert doesn't say why: %q %q", img, a.Summary, a.Verdict.Reasons)
		}
	}
}

// The same program reading your own files, run as a service, or run as
// administrator stays as calm as before: never frozen in the open.
func TestWindowsProgramsStayCalmWhereTheyHaveBusiness(t *testing.T) {
	img := `C:\Windows\SysWOW64\nslookup.exe`
	for _, tc := range []struct {
		name string
		bait string
		prep func(f *fakeOps)
	}{
		{"your password list", desktopBait, func(*fakeOps) {}},
		{"your ~/.aws", awsBait, func(*fakeOps) {}},
		{"a service (session 0)", chromeBait, func(f *fakeOps) { f.session0 = map[uint32]bool{3200: true} }},
		{"as administrator", chromeBait, func(f *fakeOps) { f.elevated[3200] = true }},
	} {
		e, f := setupKinds()
		signed(f, img, "Microsoft Windows")
		f.images[3200] = img
		tc.prep(f)
		if ok, why := e.DecideInstantWhy(3200, tc.bait); ok {
			t.Errorf("%s: frozen in the open (%s)", tc.name, why)
		}
	}
	// The preview pane and Windows Search on an app's data: as before.
	for _, img := range []string{`C:\Windows\System32\prevhost.exe`, `C:\Windows\System32\SearchProtocolHost.exe`, `C:\Windows\System32\dllhost.exe`} {
		e, f := setupKinds()
		signed(f, img, "Microsoft Windows")
		f.images[3300] = img
		if ok, why := e.DecideInstantWhy(3300, chromeBait); ok {
			t.Errorf("%s: frozen in the open (%s)", img, why)
		}
	}
}

// What the test saw after the first open: the program was held while ABA's
// record of what started it caught up, let go as a warning, and its next
// five bait opens went through as "already being handled", unjudged, for
// the claim's two seconds. Once that hold is let go, the next open is
// decided again: counted, and the third app's data is a sweep, frozen in
// the open.
func TestLetGoHoldDoesNotWaveTheNextOpensThrough(t *testing.T) {
	e, f := setupKinds()
	// A reader whose verdict is only a warning: a Microsoft-signed program
	// copied into your folders.
	img := `C:\Users\bob\AppData\Local\Programs\Tool\helper.exe`
	signed(f, img, "Microsoft Corporation")
	f.images[3400] = img
	f.created = map[uint32]int64{3400: 4242}

	// The instant path held it (claimed) and its alert let it go.
	e.claim(3400)
	at := time.Now()
	e.HandleFrozenOpen(&detect.Access{PID: 3400, Created: 4242, Path: chromeBait, Op: detect.OpRead, Time: at, FrozeAt: at}, []uint32{3400})
	if len(f.resumed) != 1 {
		t.Fatalf("a warning lets the hold go: resumed %v, alerts %+v", f.resumed, f.saved)
	}
	// Next bait: decided, not waved through.
	ok, why := e.DecideInstantWhy(3400, discordBait)
	if strings.Contains(why, "already being handled") {
		t.Fatalf("the next open went through unjudged: %s", why)
	}
	if !ok {
		// Third app: a sweep, frozen in the open.
		ok, why = e.DecideInstantWhy(3400, metamaskBait)
	}
	if !ok {
		t.Fatalf("its third app's data wasn't held: %s", why)
	}

	// While the hold is still on (not let go), a second open is still one
	// for the same catch: never a second freeze stacked on it.
	e, f = setupKinds()
	f.images[3500] = `C:\Users\bob\AppData\Local\Temp\x\stealer.exe`
	if !e.DecideInstant(3500, desktopBait) {
		t.Fatal("a stealer is frozen in the open")
	}
	if ok, why := e.DecideInstantWhy(3500, chromeBait); ok || !strings.Contains(why, "already being handled") {
		t.Fatalf("a second freeze would stack on the first: %v %s", ok, why)
	}
	// And the event log's word of the first read still joins its alert.
	e.HandleOpen(3500, desktopBait, time.Now(), []uint32{3500})
	n := len(f.saved)
	e.HandleAccess(ev(3500, f.images[3500], desktopBait, 1))
	if len(f.saved) != n {
		t.Fatalf("the event log's word of the same read made another alert: %d -> %d", n, len(f.saved))
	}
}
