package engine

// "Protect my real data" at its standard level, on unless switched off
// (realread.go, realSpreads): only a program the bait judge rates critical
// that reads the secrets of two or more apps in a short time is frozen; one
// app's data alone, and everything the judge doesn't rate critical, is a
// line in the log and nothing more. Runs on every system (Linux: in Docker
// as root for the installed-software cases, like realread_test.go).

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// realStores are the person's real stores here, by kind, in the catalog's
// order: what a program going through them would find.
func realStores(t *testing.T, kind string) []baits.Store {
	t.Helper()
	var out []baits.Store
	for _, st := range baits.RealStores(realUser(), nil) {
		if st.Kind == kind && Guarded(st) {
			out = append(out, st)
		}
	}
	return out
}

// twoBrowsers are two different browsers' real stores.
func twoBrowsers(t *testing.T) (baits.Store, baits.Store) {
	t.Helper()
	bs := realStores(t, baits.StoreBrowser)
	seen := map[string]bool{}
	var two []baits.Store
	for _, b := range bs {
		if a := strings.ToLower(realApp(b.Name)); !seen[a] {
			seen[a] = true
			two = append(two, b)
		}
	}
	if len(two) < 2 {
		t.Skipf("fewer than two browsers' stores here: %v", bs)
	}
	return two[0], two[1]
}

// readOf is the program pid reading one file of st.
func readOf(st baits.Store, pid uint32, image string, at time.Time) *detect.Access {
	f := "Login Data"
	if len(st.Files) > 0 {
		f = strings.ReplaceAll(st.Files[0], "*", "Default")
	}
	return &detect.Access{Time: at, Op: detect.OpRead, PID: pid, Image: image,
		Path: filepath.Join(st.Root, filepath.FromSlash(f)), Real: &detect.RealStore{ID: st.ID, Name: st.Name, Kind: st.Kind}}
}

// allowToday is Let it run on img's lineage today (budget.go): its reads
// of your real data go to the guard's own rules from then on (the second
// app's rule, the burst of developer keys), which these tests are about.
// (Round 2, 2026-12-14: without it, a program nobody vouches for is acted
// on at its first read of a login store.)
func allowToday(e *Engine, img string) {
	e.budget.allowEveryForTest("program:unsigned|"+strings.ToLower(img), img, time.Now().Add(-time.Minute))
}

// Reading one app's real data alone, at the standard level: noted, never
// frozen, never told (no alert, no notification), for a program you let
// run today. One nobody vouches for is acted on at that first read
// (round 2, docs/typed-and-budget.md): TestStandardOneAppByAnUnknownProgram.
func TestStandardOneAppIsOnlyNoted(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	if !e.RealGuardOn() {
		t.Fatal("the standard level isn't on")
	}
	const pid = 425101
	ops.images[pid] = downloaded()
	allowToday(e, ops.images[pid])
	e.HandleRealRead(chromeRead(t, pid, ops.images[pid]))
	if ops.frozen(pid) || len(ops.alerts()) != 0 || len(ops.told) != 0 || len(ops.blocked) != 0 {
		t.Fatalf("frozen %v, alerts: %s", ops.frozen(pid), alertWords(ops.alerts()))
	}
}

// Round 2 (docs/typed-and-budget.md): an unknown program reading one app's
// logins is acted on at that first read. Round 3: told as a stealer first,
// without "Was this you?" or an offer to let it read for the day.
func TestStandardOneAppByAnUnknownProgram(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	const pid = 425102
	ops.images[pid] = downloaded()
	e.HandleRealRead(chromeRead(t, pid, ops.images[pid]))
	as := ops.alerts()
	if len(as) != 1 {
		t.Fatalf("frozen %v, alerts: %s", ops.frozen(pid), alertWords(as))
	}
	why := strings.Join(as[0].Verdict.Reasons, " ")
	if !ops.frozen(pid) || len(as) != 1 || as[0].Verdict.Budget == nil || !as[0].Verdict.Budget.Clear || !strings.Contains(why, "how a stealer works") ||
		strings.Contains(why, "rest of the day") || strings.Contains(why, "Was this you?") {
		t.Fatalf("frozen %v, alerts: %s", ops.frozen(pid), alertWords(as))
	}
}

// The re-check of 2026-12-14 (round 2): a signed, installed program reads
// one app's real data, and a second minutes or hours later: its first is the one look (a warning), the next is held, whatever the
// spacing, through the guard's whole path (not folded into the look's
// alert).
func TestStandardSignedProgramLookThenHeld(t *testing.T) {
	a1, a2 := twoBrowsers(t)
	for _, gap := range []time.Duration{3 * time.Second, 121 * time.Second, 5*time.Minute + time.Second, 3 * time.Hour} {
		e, ops, _ := realLevel(t, config.RealDataStandard)
		const pid = 425150
		img, sig := signedInstalled("Syncer")
		installed(t, img)
		ops.images[pid] = img
		ops.sigs[img] = sig
		now := time.Now().Add(-4 * time.Hour)
		e.HandleRealRead(readOf(a1, pid, img, now))
		if ops.frozen(pid) {
			t.Fatalf("%v: frozen at the first app: %s", gap, alertWords(ops.alerts()))
		}
		e.HandleRealRead(readOf(a2, pid, img, now.Add(gap)))
		var held bool
		for _, a := range ops.alerts() {
			held = held || (a.Tier == config.TierCritical && a.Verdict.Budget != nil)
		}
		if !ops.frozen(pid) || !held {
			t.Fatalf("%v apart: frozen %v, alerts: %s", gap, ops.frozen(pid), alertWords(ops.alerts()))
		}
	}
}

// The clear-cut case: an unknown, unsigned program reads two browsers'
// real secrets one after the other: frozen at the second, cut off, and the
// alert names both apps and says plainly they were read first.
func TestStandardTwoAppsFreezesAndSaysBoth(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	a1, a2 := twoBrowsers(t)
	const pid = 425201
	img := downloaded()
	ops.images[pid] = img
	allowToday(e, img)
	now := time.Now()
	e.HandleRealRead(readOf(a1, pid, img, now))
	if ops.frozen(pid) || len(ops.alerts()) != 0 {
		t.Fatalf("frozen at the first app: %s", alertWords(ops.alerts()))
	}
	e.HandleRealRead(readOf(a2, pid, img, now.Add(3*time.Second)))
	if !ops.frozen(pid) {
		t.Fatalf("not frozen at the second app; calls %v", ops.calls)
	}
	as := ops.alerts()
	if len(as) != 1 {
		t.Fatalf("%d alerts", len(as))
	}
	a := as[0]
	m := a.Verdict.RealData
	if a.Tier != config.TierCritical || m == nil || m.App != realApp(a2.Name) || len(m.Also) != 1 || m.Also[0].App != realApp(a1.Name) {
		t.Fatalf("verdict %+v (real %+v)", a.Verdict, m)
	}
	both := "your real " + realApp(a1.Name) + " and " + realApp(a2.Name) + " passwords and cookies"
	if !strings.Contains(a.Title, both) {
		t.Errorf("title %q doesn't say %q", a.Title, both)
	}
	r := a.Verdict.Reasons[0]
	if !strings.HasPrefix(r, "It read "+both+".") || !strings.Contains(r, "It read them first") {
		t.Errorf("reason %q", r)
	}
	for _, w := range []string{"safe", "before it could"} {
		if strings.Contains(r, w) {
			t.Errorf("reason claims %q: %q", w, r)
		}
	}
	if !a.Did(config.ActionFreeze) || !a.Did(config.ActionBlockProgram) {
		t.Errorf("actions %+v", a.Actions)
	}
	if len(ops.told) != 1 {
		t.Errorf("told %d times", len(ops.told))
	}
}

// A browser's and a chat app's: two apps of two kinds, said as such.
func TestStandardBrowserAndChatApp(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	chats := realStores(t, baits.StoreSession)
	if len(chats) == 0 {
		t.Skip("no chat app store here")
	}
	b, _ := chromeStore(t)
	const pid = 425301
	img := downloaded()
	ops.images[pid] = img
	allowToday(e, img)
	now := time.Now()
	e.HandleRealRead(readOf(b, pid, img, now))
	e.HandleRealRead(readOf(chats[0], pid, img, now.Add(time.Second)))
	if !ops.frozen(pid) {
		t.Fatal("not frozen")
	}
	a := ops.alerts()[0]
	want := "your real Chrome passwords and cookies and your real " + realApp(chats[0].Name) + " login"
	if !strings.Contains(a.Title, want) {
		t.Errorf("title %q doesn't say %q", a.Title, want)
	}
}

// Two apps' data, but further apart than the window: each is its own first
// app, noted. A tool of yours that reads one app now and another later
// isn't a stealer going through them.
func TestStandardTwoAppsFarApartAreNoted(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	a1, a2 := twoBrowsers(t)
	const pid = 425401
	img := downloaded()
	ops.images[pid] = img
	allowToday(e, img)
	now := time.Now()
	e.HandleRealRead(readOf(a1, pid, img, now))
	e.HandleRealRead(readOf(a2, pid, img, now.Add(realSpreadWindow+time.Second)))
	if ops.frozen(pid) || len(ops.alerts()) != 0 {
		t.Fatalf("acted: %s", alertWords(ops.alerts()))
	}
}

// Two stores of one app (its passwords, then a store of the same app under
// another ID) are one app.
func TestStandardOneAppsTwoStoresAreOneApp(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	b, _ := chromeStore(t)
	const pid = 425501
	img := downloaded()
	ops.images[pid] = img
	allowToday(e, img)
	now := time.Now()
	e.HandleRealRead(readOf(b, pid, img, now))
	other := b
	other.ID = b.ID + "-other"
	e.HandleRealRead(readOf(other, pid, img, now.Add(time.Second)))
	if ops.frozen(pid) || len(ops.alerts()) != 0 {
		t.Fatalf("acted: %s", alertWords(ops.alerts()))
	}
}

// A stealer of several processes of one program (workers, or a fresh run
// for each app): one program, known by its file.
func TestStandardOneProgramManyProcesses(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	a1, a2 := twoBrowsers(t)
	img := downloaded()
	ops.images[425601], ops.images[425602] = img, img
	now := time.Now()
	e.HandleRealRead(readOf(a1, 425601, img, now))
	e.HandleRealRead(readOf(a2, 425602, img, now.Add(time.Second)))
	if !ops.frozen(425602) {
		t.Fatal("the second process wasn't frozen")
	}
}

// Two different unknown programs, one app each: neither is a program going
// through several apps.
func TestStandardTwoProgramsOneAppEach(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	a1, a2 := twoBrowsers(t)
	one, two := downloaded(), filepath.Join(filepath.Dir(filepath.Dir(downloaded())), "Other", filepath.Base(downloaded())+"2")
	ops.images[425701], ops.images[425702] = one, two
	allowToday(e, one)
	allowToday(e, two)
	now := time.Now()
	e.HandleRealRead(readOf(a1, 425701, one, now))
	e.HandleRealRead(readOf(a2, 425702, two, now.Add(time.Second)))
	if ops.frozen(425701) || ops.frozen(425702) || len(ops.alerts()) != 0 {
		t.Fatalf("acted: %s", alertWords(ops.alerts()))
	}
}

// Going through several apps' data as their job: a backup or sync tool, a
// search indexer, an antivirus, a password manager importing, another
// browser importing, a program you trusted. A security product and a
// program you trusted stay silent. The rest are one click (round 2,
// 2026-12-14, docs/typed-and-budget.md: being signed and installed buys
// the one look, no more): held at the second app, "Was this you?", and
// after Let it run the same sweep is silent for the rest of the day.
func TestStandardEveryNormalSweepIsQuietOrOneClick(t *testing.T) {
	type tc struct {
		name  string
		image string
		sig   provenance.Result
		rule  *config.IgnoreRule
	}
	var cases []tc
	add := func(name, app string, sig func(*provenance.Result)) {
		img, s := signedInstalled(app)
		if sig != nil {
			sig(&s)
		}
		cases = append(cases, tc{name, img, s, nil})
	}
	add("a signed backup tool", "AcmeBackup", nil)
	add("a sync client", "AcmeDrive", nil)
	add("a search indexer", "AcmeSearch", nil)
	add("an antivirus scan", "Scanner", func(s *provenance.Result) { s.Signer = "ESET, spol. s r.o." })
	add("a password manager importing", "Vaultish", nil)
	add("a migration assistant", "MoveMyPC", nil)
	if runtime.GOOS == "windows" {
		// (Signed, installed for one person in their own folders: a warning
		// about a bait, never told about real data at this level.)
		cases = append(cases, tc{"a password manager installed for one person", `C:\Users\bob\AppData\Local\Programs\Vaultish\vaultish.exe`,
			provenance.Result{Valid: true, Signer: "Vaultish Inc"}, nil})
	}
	if ff, ok := baits.ByID("firefox-profile"); ok {
		if dirs := baits.OwnerDirs(ff, realUser()); len(dirs) > 0 && len(ff.OwnerExes) > 0 {
			exe := ff.OwnerExes[len(ff.OwnerExes)-1]
			if runtime.GOOS != "windows" {
				exe = ff.OwnerExes[0]
			}
			s := provenance.Result{Valid: true, Signer: "Mozilla Corporation"}
			if runtime.GOOS == "linux" {
				s.Signer = ff.Signer
			}
			cases = append(cases, tc{"Firefox importing from two browsers", filepath.Join(dirs[0], exe), s, nil})
		}
	}
	cases = append(cases, tc{"a program you trusted", downloaded(), provenance.Result{}, &config.IgnoreRule{Path: downloaded()}})

	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.rule == nil {
				installed(t, c.image)
			}
			e, ops, cfg := realLevel(t, config.RealDataStandard)
			if c.rule != nil {
				cfg.Ignore = append(cfg.Ignore, *c.rule)
				e.Configure(cfg, config.NewState())
			}
			pid := uint32(425800 + i)
			ops.images[pid] = c.image
			if c.sig.Valid {
				ops.sigs[c.image] = c.sig
			}
			now := time.Now()
			var reads []*detect.Access
			for _, kind := range []string{baits.StoreBrowser, baits.StoreSession, baits.StoreWallet} {
				for _, st := range realStores(t, kind) {
					reads = append(reads, readOf(st, pid, c.image, now.Add(time.Duration(len(reads))*time.Second)))
				}
			}
			n := len(reads)
			if n < 2 {
				t.Skip("fewer than two stores here")
			}
			for _, oa := range reads {
				e.HandleRealRead(oa)
			}
			lineage := ""
			if oneClick := c.rule == nil && classify.SecurityVendor(c.sig) == ""; oneClick {
				var held []*alerts.Alert
				for _, a := range ops.alerts() {
					if a.Tier == config.TierCritical && a.Verdict.Budget != nil {
						held = append(held, a)
					}
				}
				if len(held) != 1 || len(ops.alerts()) > 2 || !strings.Contains(strings.Join(held[0].Verdict.Reasons, " "), "Was this you?") {
					t.Fatalf("after %d apps' data, not one click: frozen %v, alerts: %s", n, ops.frozen(pid), alertWords(ops.alerts()))
				}
				lineage = held[0].Verdict.Budget.Lineage
			} else if ops.frozen(pid) || len(ops.blocked) > 0 || len(ops.alerts()) != 0 || len(ops.told) != 0 {
				t.Fatalf("after %d apps' data: frozen %v, alerts: %s", n, ops.frozen(pid), alertWords(ops.alerts()))
			}
			// The same reads 130 ms apart, as a fast sweep does them, heard
			// 1.3 s late and the other way round (how Windows' Security log
			// can hand them over): judging by the reads' own times changes
			// nothing for these.
			e2, ops2, cfg2 := realLevel(t, config.RealDataStandard)
			if c.rule != nil {
				cfg2.Ignore = append(cfg2.Ignore, *c.rule)
				e2.Configure(cfg2, config.NewState())
			}
			ops2.images[pid] = c.image
			if c.sig.Valid {
				ops2.sigs[c.image] = c.sig
			}
			past := time.Now().Add(-1300 * time.Millisecond)
			e2.budget.allowEveryForTest(lineage, c.image, past.Add(-time.Minute)) // (the rules behind the budget, here)
			for i := n - 1; i >= 0; i-- {
				oa := *reads[i]
				r := *oa.Real
				oa.Real, oa.Time = &r, past.Add(time.Duration(i)*130*time.Millisecond)
				r.Heard = time.Now()
				e2.HandleRealRead(&oa)
			}
			if ops2.frozen(pid) || len(ops2.blocked) > 0 || len(ops2.alerts()) != 0 || len(ops2.told) != 0 {
				t.Fatalf("heard late and out of order, after %d apps' data: frozen %v, alerts: %s", n, ops2.frozen(pid), alertWords(ops2.alerts()))
			}
		})
	}
}

// Switched off: nothing at all is asked of the system, however many apps'
// data a program reads.
func TestStandardSwitchedOffDoesNothing(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataOff)
	a1, a2 := twoBrowsers(t)
	img := downloaded()
	ops.images[425901] = img
	e.HandleRealRead(readOf(a1, 425901, img, time.Now()))
	e.HandleRealRead(readOf(a2, 425901, img, time.Now()))
	if len(ops.calls) != 0 {
		t.Fatalf("calls %v", ops.calls)
	}
}

// Who the judge says is behind it decides: only the clear-cut critical
// verdicts count, never one about the person (typed, an agent, a rule, the
// file opened by them).
func TestClearCut(t *testing.T) {
	crit := classify.Verdict{Tier: config.TierCritical}
	for _, c := range []struct {
		name string
		v    classify.Verdict
		want bool
	}{
		{"unsigned, nothing vouches", crit, true},
		{"on the blocklist", classify.Verdict{Tier: config.TierCritical, Blocked: true}, true},
		{"a trick", classify.Verdict{Tier: config.TierCritical, Evasion: true}, true},
		{"a warning", classify.Verdict{Tier: config.TierWarn}, false},
		{"a note", classify.Verdict{Tier: config.TierInfo}, false},
		{"typed at a terminal", classify.Verdict{Tier: config.TierCritical, Typed: true}, false},
		{"a coding agent", classify.Verdict{Tier: config.TierCritical, Agent: "Claude Code"}, false},
		{"never stopped", classify.Verdict{Tier: config.TierCritical, NoStop: true}, false},
		{"your rule", classify.Verdict{Tier: config.TierCritical, Ignored: true, ByRule: true}, false},
		{"you opened it", classify.Verdict{Tier: config.TierCritical, Yours: true}, false},
		{"built in", classify.Verdict{Tier: config.TierCritical, Builtin: true}, false},
	} {
		if got := clearCut(c.v) != ""; got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

// A script host or tool (cp, robocopy, python) is known by its process and
// by the script hosts that ran it: two copies run by one script are one
// program; two scripts run from the same window are not.
func TestRealKeysOfScriptTools(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	tool, shell, py, term := "/bin/cp", "/bin/bash", "/usr/bin/python3", "/usr/bin/gnome-terminal-server"
	if runtime.GOOS == "windows" {
		tool, shell, py, term = `C:\Windows\System32\robocopy.exe`, `C:\Windows\System32\cmd.exe`, `C:\Python312\python.exe`, `C:\Windows\explorer.exe`
	}
	if !classify.ScriptHost(filepath.Base(tool)) || !classify.ScriptHost(filepath.Base(shell)) {
		t.Skip("no script tools known here")
	}
	anc := map[uint32][]procinfo.Ancestor{
		11: {{PID: 10, Image: shell, CreateTime: 100}, {PID: 9, Image: py, CreateTime: 90}, {PID: 2, Image: term, CreateTime: 20}},
		12: {{PID: 10, Image: shell, CreateTime: 100}, {PID: 9, Image: py, CreateTime: 90}, {PID: 2, Image: term, CreateTime: 20}},
		13: {{PID: 2, Image: term, CreateTime: 20}},
	}
	e.Ops = &ancestorOps{realOps: ops, anc: anc}
	k11, k12, k13 := e.realKeys(&detect.Access{PID: 11}, tool), e.realKeys(&detect.Access{PID: 12}, tool), e.realKeys(&detect.Access{PID: 13}, py)
	if !shares(k11, k12) {
		t.Errorf("two copies by one script share nothing: %v %v", k11, k12)
	}
	if shares(k11, k13) {
		t.Errorf("a script run from the same window shares a key: %v %v", k11, k13)
	}
	if k := e.realKeys(&detect.Access{PID: 14}, downloaded()); len(k) != 1 || !strings.HasPrefix(k[0], "i:") {
		t.Errorf("a program of its own: %v", k)
	}
}

type ancestorOps struct {
	*realOps
	anc map[uint32][]procinfo.Ancestor
}

func (a *ancestorOps) Ancestors(pid uint32) []procinfo.Ancestor { return a.anc[pid] }

func shares(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}

// bzk334d (PC test 2026-12-14): its Python stealer read the real Discord
// token store, one app, and was frozen only at the Discord PTB bait 130 ms
// later. A chat app's login read by a program nothing vouches for is now
// frozen at that first read, on every system that has the store; the
// alert says what it read.
func TestStandardTokenStoreFrozenAtTheFirstRead(t *testing.T) {
	chats := realStores(t, baits.StoreSession)
	if len(chats) == 0 {
		t.Skip("no chat app store here")
	}
	for i, st := range chats {
		e, ops, _ := realLevel(t, config.RealDataStandard)
		pid := uint32(427100 + i)
		img := downloaded()
		ops.images[pid] = img
		e.HandleRealRead(readOf(st, pid, img, time.Now()))
		if !ops.frozen(pid) {
			t.Fatalf("%s: not frozen at its first read; log %q", st.Name, ops.logs)
		}
		as := ops.alerts()
		if len(as) != 1 || as[0].Tier != config.TierCritical || as[0].Verdict.RealData == nil || as[0].Verdict.RealData.App != realApp(st.Name) {
			t.Fatalf("%s: alerts %s", st.Name, alertWords(as))
		}
		if l := ops.logged("a chat app's login, which nothing but the app reads"); len(l) != 1 {
			t.Errorf("%s: guard line %q", st.Name, ops.logs)
		}
	}
}

// The other way: a browser's data alone is still only noted (the second
// app's rule stands for everything else), and a chat app's login read by a
// program you trusted is left alone; by signed software you installed,
// it's that program's one look (a warning at most).
func TestStandardTokenStoreLeavesTheRestAlone(t *testing.T) {
	chats := realStores(t, baits.StoreSession)
	if len(chats) == 0 {
		t.Skip("no chat app store here")
	}
	st := chats[0]
	acme, signed := signedInstalled("AcmeBackup")
	for i, c := range []struct {
		name  string
		image string
		sig   provenance.Result
		rule  *config.IgnoreRule
	}{
		{"signed software you installed", acme, signed, nil},
		{"a program you trusted", downloaded(), provenance.Result{}, &config.IgnoreRule{Path: downloaded()}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.rule == nil {
				installed(t, c.image)
			}
			e, ops, cfg := realLevel(t, config.RealDataStandard)
			if c.rule != nil {
				cfg.Ignore = append(cfg.Ignore, *c.rule)
				e.Configure(cfg, config.NewState())
			}
			pid := uint32(427200 + i)
			ops.images[pid] = c.image
			if c.sig.Valid {
				ops.sigs[c.image] = c.sig
			}
			e.HandleRealRead(readOf(st, pid, c.image, time.Now()))
			// (Signed and installed: its one look, a warning at most. Round
			// 2, 2026-12-14.)
			as := ops.alerts()
			if ops.frozen(pid) || (c.rule != nil && len(as) != 0) || len(as) > 1 || (len(as) == 1 && as[0].Tier == config.TierCritical) {
				t.Errorf("%s reading %s: frozen %v, alerts %s", c.name, st.Name, ops.frozen(pid), alertWords(as))
			}
		})
	}
}

// What the alert says for a chat app's login read on its own: why, and
// what to do (sign out everywhere ends the stolen login), never "every
// read" (the level is standard).
func TestStandardTokenStoreWords(t *testing.T) {
	chats := realStores(t, baits.StoreSession)
	if len(chats) == 0 {
		t.Skip("no chat app store here")
	}
	e, ops, _ := realLevel(t, config.RealDataStandard)
	const pid = 427301
	ops.images[pid] = downloaded()
	e.HandleRealRead(readOf(chats[0], pid, ops.images[pid], time.Now()))
	as := ops.alerts()
	if len(as) != 1 {
		t.Fatalf("%d alerts", len(as))
	}
	r := as[0].Verdict.Reasons[0]
	if strings.Contains(r, "every read") || !strings.Contains(r, "token stealer") || !strings.Contains(r, "sign out of "+realApp(chats[0].Name)+" on every device") {
		t.Errorf("reason %q", r)
	}
}

// Discord itself and its updater, signed by Discord where it installs,
// reading its own token store: never judged (realOwner), as before.
func TestStandardTokenStoreDiscordItself(t *testing.T) {
	st := storeByID(t, "discord")
	spec, ok := baits.ByID("discord")
	if !ok {
		t.Skip("no Discord bait here")
	}
	dirs := baits.OwnerDirs(spec, realUser())
	if len(dirs) == 0 || len(spec.OwnerExes) == 0 {
		t.Skip("no Discord install folder here")
	}
	for i, exe := range spec.OwnerExes {
		img := filepath.Join(dirs[0], exe)
		e, ops, _ := realLevel(t, config.RealDataStandard)
		pid := uint32(427400 + i)
		ops.images[pid] = img
		signer := "Discord Inc."
		if runtime.GOOS == "darwin" {
			signer = "Discord, Inc. (53Q6R32WPB)" // (as macOS gives it: the legal name and its team)
		}
		ops.sigs[img] = provenance.Result{Signed: true, Valid: true, Signer: signer}
		e.HandleRealRead(readOf(st, pid, img, time.Now()))
		if ops.frozen(pid) || len(ops.alerts()) != 0 {
			t.Errorf("%s: frozen %v, alerts %s", img, ops.frozen(pid), alertWords(ops.alerts()))
		}
	}
}
