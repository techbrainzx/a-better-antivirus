package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

const conhost = `C:\Windows\System32\conhost.exe`

func mine(pid uint32, image string) *detect.Access {
	return &detect.Access{PID: pid, Image: image, Op: detect.OpMine, Time: time.Now(), Mine: &detect.Mine{
		Pool: "pool.hashvault.pro", PoolSure: true, Port: 443, TLS: true, Method: "login",
		Wallet: "43iNancbmDEMOkv43M", Pass: "RealBigTonka#", Agent: "XMRig/6.24.0 (Windows NT 10.0; Win64; x64)", Algo: []string{"rx/0"}}}
}

// The real case: a miner hollowed out conhost.exe, a program Microsoft
// signed. Its login at the fake pool is the evidence; the signature and the
// system folder change nothing.
func TestPoolClientInsideSignedSystemProgramIsCaught(t *testing.T) {
	e, f := setup("balanced")
	signed(f, conhost, "Microsoft Windows")
	e.HandleAccess(mine(600, conhost))
	a := only(f)
	if a == nil {
		t.Fatal("no alert for a miner")
	}
	if a.Kind != alerts.KindPoolClient || a.Tier != config.TierCritical || !a.Did(config.ActionFreeze) {
		t.Fatalf("want a critical miner alert that froze it: %+v", a)
	}
	if a.Title != "Crypto miner caught: conhost.exe tried to mine on your PC" {
		t.Errorf("title: %q", a.Title)
	}
	if len(a.Baits) != 1 || a.Baits[0].ID != PoolLogin || a.Baits[0].Access != "mine" || a.Baits[0].Path != "pool.hashvault.pro:443" {
		t.Errorf("bait hit: %+v", a.Baits)
	}
	why := strings.Join(a.Verdict.Reasons, " | ")
	for _, want := range []string{"tried to mine cryptocurrency", "43iNancbmDEMOkv43M", "XMRig/6.24.0", "pool.hashvault.pro", "conhost.exe is part of Windows, and Windows' own programs never mine", "ABA sent nothing anywhere"} {
		if !strings.Contains(why, want) {
			t.Errorf("the alert should say %q: %v", want, a.Verdict.Reasons)
		}
	}
	if len(f.desktop) != 1 {
		t.Errorf("notified: desktop %v", f.desktop)
	}
	if a.Mine == nil || a.Mine.Wallet != "43iNancbmDEMOkv43M" || a.Mine.Pool != "pool.hashvault.pro" {
		t.Errorf("the popup's facts: %+v", a.Mine)
	}
}

// A rule that trusts the program (from an earlier alert, or by hand) doesn't
// let it mine.
func TestPoolClientTrustedByRuleIsStillCaught(t *testing.T) {
	e, f := setup("balanced")
	img := `C:\Users\bob\AppData\Local\Programs\miner\xmrig.exe`
	signed(f, img, "Some Publisher")
	e.cfg.Ignore = []config.IgnoreRule{{Path: img}, {Signer: "Some Publisher"}}
	e.Configure(e.cfg, stateWithAll())
	e.HandleAccess(mine(601, img))
	a := only(f)
	if a == nil || a.Tier != config.TierCritical || !a.Did(config.ActionFreeze) || !a.Did(config.ActionBlockProgram) {
		t.Fatalf("want it frozen and cut off whatever the rules say: %+v", a)
	}
}

// Alert only: told, nothing touched.
func TestPoolClientAlertOnly(t *testing.T) {
	e, f := setup("alert")
	e.HandleAccess(mine(602, `C:\Users\bob\Downloads\game\launcher.exe`))
	a := only(f)
	if a == nil || a.Kind != alerts.KindPoolClient || len(a.Actions) != 0 || len(f.suspended) != 0 {
		t.Fatalf("want an alert and nothing else: %+v suspended %v", a, f.suspended)
	}
}

// The same miner connecting again (its next pool, its retry) joins the alert.
func TestPoolClientAgainJoinsTheAlert(t *testing.T) {
	e, f := setup("balanced")
	img := `C:\Users\bob\AppData\Local\Temp\m\svc.exe`
	e.HandleAccess(mine(603, img))
	again := mine(603, img)
	again.Mine.Pool, again.Mine.Port = "gulf.moneroocean.stream", 10128
	e.HandleAccess(again)
	e.HandleAccess(mine(603, img))
	if len(f.saved) != 1 {
		t.Fatalf("%d alerts", len(f.saved))
	}
	if a := only(f); len(a.Baits) != 2 {
		t.Errorf("baits: %+v", a.Baits)
	}
}

func TestMineWithoutDetailsIsIgnored(t *testing.T) {
	e, f := setup("balanced")
	e.HandleAccess(&detect.Access{PID: 605, Image: `C:\x.exe`, Op: detect.OpMine, Time: time.Now()})
	if len(f.saved) != 0 {
		t.Fatalf("a mine report without details raised an alert")
	}
}

// What the miner sent is shown as it was, never trusted as text to act on.
func TestMineVerdictWithoutPool(t *testing.T) {
	v := mineVerdict(&detect.Mine{Port: 3333}, `C:\Users\bob\x.exe`, false)
	if v.Tier != config.TierCritical || !strings.Contains(v.Reasons[0], "a mining pool,") {
		t.Errorf("%+v", v)
	}
	if strings.Contains(strings.Join(v.Reasons, " "), "part of Windows") {
		t.Error("an ordinary program called part of Windows")
	}
	if MinePlace(nil) != "a mining pool" || MinePlace(&detect.Mine{Port: 80}) != "a mining pool (port 80)" {
		t.Error("minePlace")
	}
}

// The test case (SilentCryptoPoolClient, 2026-11-30): its loader hollowed out two
// conhost.exe, a watchdog and the miner, then exited. Only the miner logs in
// at the fake pool; freezing only it left the watchdog to start a new miner
// a moment after "Kill it". The watchdog is frozen with it now. A plain
// conhost.exe that loader also started, and a hollowed program that isn't a
// Windows one, are left alone.
func TestPoolClientsHollowedWatchdogIsFrozenWithIt(t *testing.T) {
	e, f := setup("balanced")
	signed(f, conhost, "Microsoft Windows")
	other := `C:\Users\bob\AppData\Roaming\x\helper.exe`
	f.images[610], f.images[611], f.images[612] = conhost, conhost, other
	f.injected[600] = "a whole program"
	f.injected[610] = "a whole program"
	f.injected[612] = "a whole program"
	f.siblings = map[uint32][]procinfo.Ancestor{600: {{PID: 610, Image: conhost}, {PID: 611, Image: conhost}, {PID: 612, Image: other}}}
	e.HandleAccess(mine(600, conhost))
	a := only(f)
	if a == nil || !a.Did(config.ActionFreeze) {
		t.Fatalf("want the miner frozen: %+v", a)
	}
	got := map[uint32]bool{}
	for _, p := range frozenPIDs(f) {
		got[p] = true
	}
	if !got[600] || !got[610] {
		t.Errorf("the miner and its hollowed watchdog should both be frozen: %v", frozenPIDs(f))
	}
	if got[611] || got[612] {
		t.Errorf("a plain conhost.exe, or a program that isn't Windows', shouldn't be: %v", frozenPIDs(f))
	}
}

// A Windows program that reads a bait without running injected code isn't
// grounds to freeze its siblings.
func TestPlainSystemReaderLeavesSiblingsAlone(t *testing.T) {
	e, f := setup("strict")
	signed(f, conhost, "Microsoft Windows")
	f.images[710] = conhost
	f.injected[710] = "a whole program"
	f.siblings = map[uint32][]procinfo.Ancestor{700: {{PID: 710, Image: conhost}}}
	e.HandleAccess(ev(700, conhost, desktopBait, 1))
	for _, p := range frozenPIDs(f) {
		if p == 710 {
			t.Fatalf("froze a sibling of a reader that runs no injected code: %v", frozenPIDs(f))
		}
	}
}
