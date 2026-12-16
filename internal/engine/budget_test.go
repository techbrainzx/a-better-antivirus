package engine

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// One look, then the same rules for everyone (budget.go,
// docs/typed-and-budget.md). The re-check of 2026-12-14 (round 2) stepped
// around every time window: reads spaced 61 s, 2 min or 5 min apart, one
// app per terminal tab, a helper per read. Each of its cases must reach the
// threshold here, and the ordinary things people do must stay quiet or
// one click.

// budgetOps is kindOps with signatures and a log.
type budgetOps struct {
	*kindOps
	sigs map[string]provenance.Result
	logs []string
	cmds map[uint32]string
}

func (o *budgetOps) CommandLine(pid uint32) string             { return o.cmds[pid] }
func (o *budgetOps) RecordedCommandLine(uint32, int64) string  { return "" }
func (o *budgetOps) Lineage(uint32, int64) []procinfo.Ancestor { return nil }

func (o *budgetOps) Verify(p string) provenance.Result { return o.sigs[p] }
func (o *budgetOps) Logf(f string, a ...any)           { o.logs = append(o.logs, f) }
func (o *budgetOps) PendingTest() *TestRequest         { return nil }
func (o *budgetOps) UserSession(uint32) bool           { return true }
func (o *budgetOps) Elevated(uint32) bool              { return false }

func budgetEngine() (*Engine, *budgetOps, *classify.Classifier) {
	k := &kindOps{images: map[uint32]string{}, parents: map[uint32][]procinfo.Ancestor{}}
	ops := &budgetOps{kindOps: k, sigs: map[string]provenance.Result{}, cmds: map[uint32]string{}}
	e := New(ops, 1)
	e.cfg = config.Default()
	e.baitNames = map[string]string{"desktop-passwords": "password list on the Desktop", "seed-phrase": "Recovery phrase",
		"documents-passwords": "password list in Documents", "exodus": "Exodus wallet", "brave": "Brave browser profile"}
	cls := &classify.Classifier{Ancestors: func(p uint32) []procinfo.Ancestor { return k.parents[p] }}
	return e, ops, cls
}

var appleSig = provenance.Result{Valid: true, Signer: "Software Signing"}

// allowEveryForTest lets line's program image read any unit for a day
// from at: for the tests of the rules behind the budget (the sweep, the
// guard's second app), which a held read would otherwise stop first.
func (b *budgetBook) allowEveryForTest(line, image string, at time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.initLocked()
	b.allow[allowKey(line, image)] = budgetAllow{until: at.Add(budgetDay), every: true}
}

// click is Unfreeze once on the held verdict v at at (answered.go).
func click(e *Engine, v classify.Verdict, at time.Time) {
	e.budget.allowFor(v.Budget.Lineage, v.Budget.Image, v.Budget.Units, at)
}

// typedAt is a command typed into the shell shellPID.
func typedAt(shellPID uint32) classify.Verdict {
	return classify.Verdict{Tier: config.TierWarn, Typed: true, Session: procinfo.Ancestor{PID: shellPID, Image: "/bin/zsh", CreateTime: int64(shellPID)},
		Reasons: []string{"cat was run from a terminal"}}
}

// Baits through terminals, however spaced out or spread over tabs: the
// second different one is held, "Was this you?".
func TestBudgetBaitsAddUp(t *testing.T) {
	baitsRead := []struct{ id, path string }{{"brave", "/Users/a/Library/Application Support/BraveSoftware/x"}, {"exodus", "/Users/a/Library/Application Support/Exodus/x"},
		{"seed-phrase", "/Users/a/Documents/seed.txt"}, {"desktop-passwords", "/Users/a/Desktop/passwords.txt"}}
	for _, c := range []struct {
		name    string
		gap     time.Duration
		newTabs bool // each read through a new terminal tab
	}{
		{"61 s apart", 61 * time.Second, false},
		{"2 min apart", 2*time.Minute + time.Second, false},
		{"5 min 1 s apart (the re-check's V05 case)", 5*time.Minute + time.Second, false},
		{"3 hours apart", 3 * time.Hour, false},
		{"one per new terminal tab", time.Second, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, ops, cls := budgetEngine()
			now := time.Now()
			for i, b := range baitsRead {
				shell := uint32(20)
				if c.newTabs {
					shell = uint32(20 + i)
				}
				pid := uint32(40 + i)
				ops.images[pid] = "/bin/cat"
				v := e.budgetBait(cls, typedAt(shell), pid, int64(pid), "/bin/cat", appleSig, "501", b.id, b.path, now.Add(time.Duration(i)*c.gap))
				switch {
				case i == 0 && v.Tier != config.TierWarn:
					t.Fatalf("first bait: %s %v", v.Tier, v.Reasons)
				case i > 0 && (v.Tier != config.TierCritical || v.Budget == nil || !strings.HasPrefix(v.Reasons[0], "Was this you?")):
					t.Fatalf("bait %d (%s): %s %v", i, b.id, v.Tier, v.Reasons)
				}
			}
		})
	}
}

// What stays the one look: the same bait again (or another file of the
// same folder), and a lineage you let run today.
func TestBudgetBaitLooks(t *testing.T) {
	now := time.Now()
	e, ops, cls := budgetEngine()
	ops.images[40] = "/bin/cat"
	read := func(id, path string, at time.Time) classify.Verdict {
		return e.budgetBait(cls, typedAt(20), 40, 40, "/bin/cat", appleSig, "501", id, path, at)
	}
	if v := read("brave", "/x/Brave/Login Data", now); v.Tier != config.TierWarn {
		t.Fatalf("first: %s", v.Tier)
	}
	if v := read("brave", "/x/Brave/Cookies", now.Add(time.Hour)); v.Tier != config.TierWarn {
		t.Fatalf("the same bait again: %s %v", v.Tier, v.Reasons)
	}
	held := read("exodus", "/x/Exodus/seed", now.Add(2*time.Hour))
	if held.Tier != config.TierCritical {
		t.Fatalf("a second bait: %s", held.Tier)
	}
	// Unfreeze once on that alert: cat may read those two for the day; a
	// third is held again, and so is another program on them.
	click(e, held, now.Add(2*time.Hour))
	if v := read("exodus", "/x/Exodus/seed2", now.Add(3*time.Hour)); v.Tier != config.TierWarn {
		t.Fatalf("allowed today: %s %v", v.Tier, v.Reasons)
	}
	if v := read("seed-phrase", "/Users/a/Documents/seed.txt", now.Add(3*time.Hour)); v.Tier != config.TierCritical {
		t.Fatalf("a unit not on the card: %s %v", v.Tier, v.Reasons)
	}
	ops.images[42] = "/usr/bin/tar"
	if v := e.budgetBait(cls, typedAt(20), 42, 42, "/usr/bin/tar", appleSig, "501", "exodus", "/x/Exodus/seed", now.Add(3*time.Hour)); v.Tier != config.TierCritical {
		t.Fatalf("another program of the same terminals: %s %v", v.Tier, v.Reasons)
	}
	// Another user's terminals are another lineage.
	if v := e.budgetBait(cls, typedAt(30), 41, 41, "/bin/cat", appleSig, "502", "exodus", "/x/Exodus/seed", now); v.Tier != config.TierWarn {
		t.Fatalf("another user's first look: %s", v.Tier)
	}
	// A day later, the count starts over.
	if v := read("exodus", "/x/Exodus/seed", now.Add(budgetDay+4*time.Hour)); v.Tier != config.TierWarn {
		t.Fatalf("next day: %s %v", v.Tier, v.Reasons)
	}
}

// A tool that sends what it reads gets no look: held at its first bait.
func TestBudgetSenderGetsNoLook(t *testing.T) {
	e, ops, cls := budgetEngine()
	ops.images[40] = "/usr/bin/curl"
	v := e.budgetBait(cls, typedAt(20), 40, 40, "/usr/bin/curl", appleSig, "501", "brave", "/x/Brave/Login Data", time.Now())
	if v.Tier != config.TierCritical || v.Budget == nil || v.Budget.Tool != toolSends {
		t.Fatalf("%s %+v", v.Tier, v.Budget)
	}
	if !v.Budget.Typed || !strings.Contains(strings.Join(v.Reasons, " "), "looks like something typed") {
		t.Errorf("the typed hint: %v", v.Reasons)
	}
}

// What the budget leaves alone: your rule, the system's own programs, a
// critical verdict (already caught), the genuine app in its decoy.
func TestBudgetLeavesSettledVerdicts(t *testing.T) {
	e, ops, cls := budgetEngine()
	ops.images[40] = "/bin/cat"
	for _, v := range []classify.Verdict{{Tier: config.TierInfo, Ignored: true, ByRule: true}, {Tier: config.TierInfo, Builtin: true},
		{Tier: config.TierWarn, DecoyOwner: true}, {Tier: config.TierWarn, Yours: true}} {
		for i, id := range []string{"brave", "exodus", "seed-phrase"} {
			if got := e.budgetBait(cls, v, 40, 40, "/bin/cat", appleSig, "501", id, "/x/"+id, time.Now().Add(time.Duration(i)*time.Second)); got.Tier == config.TierCritical {
				t.Fatalf("%+v: held at %s", v, id)
			}
		}
	}
}

// realRead is pid (image) reading one file of store st.
func budgetRead(pid uint32, image string, st detect.RealStore, at time.Time) *detect.Access {
	r := st
	return &detect.Access{Time: at, Op: detect.OpRead, PID: pid, Image: image, Created: int64(pid), UserID: "501", Path: "/Users/a/x", Real: &r}
}

var (
	bChrome   = detect.RealStore{ID: "chrome-profile", Name: "your Chrome", Kind: baits.StoreBrowser}
	bBrave    = detect.RealStore{ID: "brave-profile", Name: "your Brave", Kind: baits.StoreBrowser}
	bFirefox  = detect.RealStore{ID: "firefox-profile", Name: "your Firefox", Kind: baits.StoreBrowser}
	bExodus   = detect.RealStore{ID: "exodus", Name: "your Exodus wallet", Kind: baits.StoreWallet}
	bMetaMask = detect.RealStore{ID: "chrome-profile", Name: "your MetaMask wallet", Kind: baits.StoreWallet, In: "Chrome"}
	bPhantom  = detect.RealStore{ID: "chrome-profile", Name: "your Phantom wallet", Kind: baits.StoreWallet, In: "Chrome"}
	bDiscord  = detect.RealStore{ID: "discord", Name: "your Discord token store", Kind: baits.StoreSession}
	bSSH      = detect.RealStore{ID: "ssh", Name: "your SSH keys", Kind: baits.StoreKeys, Dev: "ssh"}
	bAWS      = detect.RealStore{ID: "aws-keys", Name: "your AWS keys", Kind: baits.StoreKeys, Dev: "aws"}
)

// The re-check's real-data cases: each reaches the threshold.
func TestBudgetRealDataAddsUp(t *testing.T) {
	apps := []detect.RealStore{bChrome, bBrave, bFirefox, bExodus}
	t.Run("one app per 2 min 1 s through one terminal, read with cat", func(t *testing.T) {
		e, ops, cls := budgetEngine()
		now := time.Now()
		for i, st := range apps {
			pid := uint32(31 + i)
			ops.images[pid] = "/bin/cat"
			got := e.budgetReal(cls, typedAt(20), budgetRead(pid, "/bin/cat", st, now.Add(time.Duration(i)*121*time.Second)), "/bin/cat", appleSig)
			if (i == 0) != (got == "look") || got == "" {
				t.Fatalf("app %d (%s): %q", i, st.Name, got)
			}
		}
	})
	t.Run("each app through its own new terminal", func(t *testing.T) {
		e, ops, cls := budgetEngine()
		now := time.Now()
		for i, st := range apps {
			pid := uint32(41 + i)
			ops.images[pid] = "/bin/cat"
			got := e.budgetReal(cls, typedAt(uint32(60+i)), budgetRead(pid, "/bin/cat", st, now.Add(time.Duration(i)*time.Second)), "/bin/cat", appleSig)
			if (i == 0) != (got == "look") || got == "" {
				t.Fatalf("app %d: %q", i, got)
			}
		}
	})
	t.Run("a browser, then wallet add-ons in it", func(t *testing.T) {
		e, ops, cls := budgetEngine()
		ops.images[51] = "/bin/cat"
		now := time.Now()
		if got := e.budgetReal(cls, typedAt(20), budgetRead(51, "/bin/cat", bChrome, now), "/bin/cat", appleSig); got != "look" {
			t.Fatalf("Chrome: %q", got)
		}
		if got := e.budgetReal(cls, typedAt(20), budgetRead(51, "/bin/cat", bMetaMask, now.Add(time.Second)), "/bin/cat", appleSig); got == "" || got == "look" {
			t.Fatalf("MetaMask in Chrome: %q", got)
		}
	})
	t.Run("an archive of only the secret folders (tar)", func(t *testing.T) {
		e, ops, cls := budgetEngine()
		ops.images[52] = "/usr/bin/tar"
		got := e.budgetReal(cls, typedAt(20), budgetRead(52, "/usr/bin/tar", bChrome, time.Now()), "/usr/bin/tar", appleSig)
		if !strings.Contains(got, "archive") {
			t.Fatalf("%q", got)
		}
	})
	t.Run("copied away (cp) or sent (curl) at the first read", func(t *testing.T) {
		e, ops, cls := budgetEngine()
		for i, img := range []string{"/bin/cp", "/usr/bin/curl", "/usr/bin/rsync"} {
			pid := uint32(53 + i)
			ops.images[pid] = img
			if got := e.budgetReal(cls, typedAt(uint32(20+i)), budgetRead(pid, img, bBrave, time.Now()), img, appleSig); got == "" || got == "look" {
				t.Fatalf("%s: %q", img, got)
			}
		}
	})
	t.Run("an interpreter at the first read (python)", func(t *testing.T) {
		e, ops, cls := budgetEngine()
		ops.images[56] = "/usr/bin/python3"
		if got := e.budgetReal(cls, typedAt(20), budgetRead(56, "/usr/bin/python3", bChrome, time.Now()), "/usr/bin/python3", appleSig); got == "" || got == "look" {
			t.Fatalf("%q", got)
		}
	})
	t.Run("a signed program reading through a helper per read (esentutl, then cmd)", func(t *testing.T) {
		e, ops, cls := budgetEngine()
		app := `C:\Users\bob\AppData\Local\Sync\sync.exe`
		ops.sigs[app] = provenance.Result{Valid: true, Signer: "Stolen Cert Ltd"}
		now := time.Now()
		for i, h := range []string{`C:\Windows\System32\esentutl.exe`, `C:\Windows\System32\cmd.exe`} {
			pid := uint32(57 + i)
			ops.images[pid] = h
			ops.sigs[h] = provenance.Result{Valid: true, Signer: "Microsoft Windows"}
			ops.parents[pid] = []procinfo.Ancestor{{PID: 70, Image: app, CreateTime: 70}}
			v := classify.Verdict{Tier: config.TierWarn, Reasons: []string{"signed"}}
			if got := e.budgetReal(cls, v, budgetRead(pid, h, apps[i], now.Add(time.Duration(i)*time.Hour)), h, ops.sigs[h]); got == "" || got == "look" {
				t.Fatalf("%s: %q", h, got)
			}
		}
	})
	t.Run("a signed program reading for itself, slowly (U05)", func(t *testing.T) {
		e, ops, cls := budgetEngine()
		app := `C:\Users\bob\AppData\Local\Sync\sync.exe`
		ops.sigs[app] = provenance.Result{Valid: true, Signer: "Stolen Cert Ltd"}
		ops.images[71] = app
		v := classify.Verdict{Tier: config.TierWarn, Reasons: []string{"signed"}}
		now := time.Now()
		// (Signed, in a folder you can write to: held at its first read of
		// a login store, re-check 2; a browser's or a password manager's
		// signer gets its look.)
		if got := e.budgetReal(cls, v, budgetRead(71, app, bChrome, now), app, ops.sigs[app]); !strings.Contains(got, "first read") {
			t.Fatalf("first app: %q", got)
		}
		e2, ops2, cls2 := budgetEngine()
		pm := `C:\Users\bob\AppData\Local\Programs\Bitwarden\Bitwarden.exe`
		ops2.sigs[pm] = provenance.Result{Valid: true, Signer: "Bitwarden Inc."}
		ops2.images[72] = pm
		if got := e2.budgetReal(cls2, v, budgetRead(72, pm, bChrome, now), pm, ops2.sigs[pm]); got != "look" {
			t.Fatalf("a password manager importing: %q", got)
		}
		if got := e.budgetReal(cls, v, budgetRead(71, app, bExodus, now.Add(3*time.Hour)), app, ops.sigs[app]); got == "" || got == "look" {
			t.Fatalf("second app 3 hours later: %q", got)
		}
	})
}

// What stays quiet, or one click.
func TestBudgetRealDataFalseAlarms(t *testing.T) {
	t.Run("a developer's first fast command: cat ~/.aws/credentials", func(t *testing.T) {
		e, ops, cls := budgetEngine()
		ops.images[31] = "/bin/cat"
		if got := e.budgetReal(cls, typedAt(20), budgetRead(31, "/bin/cat", bAWS, time.Now()), "/bin/cat", appleSig); got != "look" {
			t.Fatalf("%q", got)
		}
	})
	t.Run("a deploy tool reading SSH and AWS keys: one unit", func(t *testing.T) {
		e, ops, cls := budgetEngine()
		img := "/Users/a/projects/shop/deploy"
		ops.images[32] = img
		v := classify.Verdict{Tier: config.TierWarn}
		now := time.Now()
		for i, st := range []detect.RealStore{bSSH, bAWS} {
			if got := e.budgetReal(cls, v, budgetRead(32, img, st, now.Add(time.Duration(i)*time.Second)), img, provenance.Result{}); got != "look" {
				t.Fatalf("%s: %q", st.Name, got)
			}
		}
	})
	t.Run("an editor opening one key file", func(t *testing.T) {
		e, ops, cls := budgetEngine()
		ops.images[33] = "/usr/bin/vim"
		if got := e.budgetReal(cls, typedAt(20), budgetRead(33, "/usr/bin/vim", bSSH, time.Now()), "/usr/bin/vim", appleSig); got != "look" {
			t.Fatalf("%q", got)
		}
	})
	t.Run("a password manager importing from Chrome: the one look", func(t *testing.T) {
		e, ops, cls := budgetEngine()
		pm := "/Applications/1Password.app/Contents/MacOS/1Password"
		ops.sigs[pm] = provenance.Result{Valid: true, Signer: "Developer ID Application: AgileBits Inc."}
		ops.images[34] = pm
		if got := e.budgetReal(cls, classify.Verdict{Tier: config.TierInfo}, budgetRead(34, pm, bChrome, time.Now()), pm, ops.sigs[pm]); got != "look" {
			t.Fatalf("%q", got)
		}
	})
	t.Run("a browser migrating profiles: look, then one click for the day", func(t *testing.T) {
		e, ops, cls := budgetEngine()
		opera := `C:\Users\bob\AppData\Local\Programs\Opera GX\opera.exe`
		ops.sigs[opera] = provenance.Result{Valid: true, Signer: "Opera Norway AS"}
		ops.images[35] = opera
		v := classify.Verdict{Tier: config.TierInfo}
		now := time.Now()
		if got := e.budgetReal(cls, v, budgetRead(35, opera, bChrome, now), opera, ops.sigs[opera]); got != "look" {
			t.Fatalf("Chrome: %q", got)
		}
		oa := budgetRead(35, opera, bFirefox, now.Add(time.Hour))
		if got := e.budgetReal(cls, v, oa, opera, ops.sigs[opera]); got == "" || got == "look" {
			t.Fatalf("Firefox an hour later: %q", got)
		}
		e.budget.allowFor(oa.Real.Lineage, opera, oa.Real.BudgetUnits, now.Add(time.Hour)) // (Unfreeze once)
		if got := e.budgetReal(cls, v, budgetRead(35, opera, bFirefox, now.Add(2*time.Hour)), opera, ops.sigs[opera]); got != "" {
			t.Fatalf("after Unfreeze once: %q", got)
		}
	})
	t.Run("a copy typed at a terminal: no look on a bait, then one click (re-check 2)", func(t *testing.T) {
		// (A real backup or sync tool ABA knows is exempt: BudgetExempt. A
		// copy or an archive of your secrets is what a stealer makes.)
		e, ops, cls := budgetEngine()
		ops.images[36] = "/usr/bin/rsync"
		now := time.Now()
		v := e.budgetBait(cls, typedAt(20), 36, 36, "/usr/bin/rsync", appleSig, "501", "desktop-passwords", "/Users/a/Desktop/passwords.txt", now)
		if v.Tier != config.TierCritical || v.Budget == nil || v.Budget.Lineage != "terminal:501" || v.Budget.Tool != toolCopies {
			t.Fatalf("first: %s %+v", v.Tier, v.Budget)
		}
		click(e, v, now)
		if v := e.budgetBait(cls, typedAt(20), 36, 36, "/usr/bin/rsync", appleSig, "501", "desktop-passwords", "/Users/a/Desktop/passwords.txt", now.Add(time.Second)); v.Tier != config.TierWarn {
			t.Fatalf("after Unfreeze once: %s", v.Tier)
		}
		ops.images[37] = "/usr/bin/tar"
		if v := e.budgetBait(cls, typedAt(20), 37, 37, "/usr/bin/tar", appleSig, "501", "exodus", "/x/Exodus/seed", now.Add(time.Hour)); v.Tier != config.TierCritical || v.Budget.Tool != toolPacks {
			t.Fatalf("an archiver's first bait: %s", v.Tier)
		}
	})
	t.Run("a cloud CLI reading its own credentials is the owner (never reaches the budget)", func(t *testing.T) {
		// (realOwner lets the app's own program go before anything else:
		// realread_test.go's owner cases. Here: its look, if it did.)
		e, ops, cls := budgetEngine()
		ops.images[37] = "/usr/local/bin/aws"
		if got := e.budgetReal(cls, typedAt(20), budgetRead(37, "/usr/local/bin/aws", bAWS, time.Now()), "/usr/local/bin/aws", provenance.Result{}); strings.Contains(got, "first read") {
			t.Fatalf("%q", got)
		}
	})
}

// Lineages: versioned per-user apps are one; a signer's unrelated programs
// aren't pooled; a script host counts under what started it.
func TestBudgetLineages(t *testing.T) {
	e, ops, cls := budgetEngine()
	discordSig := provenance.Result{Valid: true, Signer: "Discord Inc."}
	ms := provenance.Result{Valid: true, Signer: "Microsoft Corporation"}
	key := func(pid uint32, img string, sig provenance.Result) string {
		ops.images[pid] = img
		return e.lineageOf(cls, classify.Verdict{Tier: config.TierWarn}, pid, int64(pid), img, sig, "501").key
	}
	d1 := key(1, `C:\Users\bob\AppData\Local\Discord\app-1.0.9\Discord.exe`, discordSig)
	d2 := key(2, `C:\Users\bob\AppData\Local\Discord\app-1.0.10\Discord.exe`, discordSig)
	if d1 != d2 {
		t.Errorf("Discord's update is another lineage: %q, %q", d1, d2)
	}
	// Installed (where only an administrator writes): a signer's programs
	// aren't pooled. In a folder you can write to they are, by the signer
	// alone (re-check 2: four signed copies in four folders, four looks).
	installed := map[string][2]string{"darwin": {"/Applications/Visual Studio Code.app/Contents/MacOS/Electron", "/Applications/Microsoft Teams.app/Contents/MacOS/Teams"},
		"windows": {`C:\Program Files\Microsoft VS Code\Code.exe`, `C:\Program Files\Microsoft\Teams\Teams.exe`}}[runtime.GOOS]
	if installed[0] != "" && !cls.UserWritable(installed[0]) {
		if code, teams := key(3, installed[0], ms), key(4, installed[1], ms); code == teams {
			t.Errorf("one signer's two installed programs pooled: %q", code)
		}
	}
	dir := t.TempDir()
	stolen := provenance.Result{Valid: true, Signer: "Stolen Cert Ltd"}
	var copies []string
	for i, sub := range []string{"Sync", "SyncHelper", "Updater", "Cache"} {
		copies = append(copies, key(uint32(20+i), filepath.Join(dir, sub, "sync.exe"), stolen))
	}
	if copies[0] != copies[1] || copies[0] != copies[2] || copies[0] != copies[3] {
		t.Errorf("signed copies in four folders are four lineages: %q", copies)
	}
	ops.parents[5] = []procinfo.Ancestor{{PID: 6, Image: "/Users/a/Downloads/x/tool", CreateTime: 6}}
	py := "/usr/bin/python3"
	if runtime.GOOS == "windows" {
		py = `C:\Program Files\Python312\python.exe`
	}
	if py := key(5, py, appleSig); !strings.Contains(py, "/users/a/downloads/x/tool") {
		t.Errorf("python's reads not under what started it: %q", py)
	}
	if _, err := os.Stat("/usr/bin/tmux"); runtime.GOOS == "darwin" || err == nil {
		ops.parents[7] = []procinfo.Ancestor{{PID: 8, Image: "/bin/zsh", CreateTime: 8}, {PID: 9, Image: "/usr/bin/tmux", CreateTime: 9}}
		if k := key(7, "/bin/cat", appleSig); k != "terminal:501" {
			t.Errorf("a command in the system's tmux, not taken for typed: %q", k)
		}
	}
	// Re-check 2: a file merely named tmux in your home folder isn't your
	// terminals (a terminal host by its name AND place).
	ops.parents[10] = []procinfo.Ancestor{{PID: 11, Image: "/Users/a/.cache/x/tmux", CreateTime: 11}}
	if k := key(10, "/bin/cat", appleSig); k == "terminal:501" {
		t.Errorf("a file named tmux in ~/.cache joins the terminals: %q", k)
	}
	if a, b := productDir("/Applications/Foo.app/Contents/MacOS/Foo"), productDir("/Applications/Foo.app/Contents/Frameworks/Foo Helper.app/Contents/MacOS/Foo Helper"); a != b {
		t.Errorf("an app's helper is another product: %q, %q", a, b)
	}
}

// A read held past its look, answered Let it run: allowed for the day
// (answered.go reads the alert's lineage).
func TestBudgetHeldIsOneClick(t *testing.T) {
	var b budgetBook
	now := time.Now()
	b.note("terminal:501", "/bin/cat", budgetUnit{key: "bait:brave", at: now})
	if !b.held("terminal:501", "/bin/cat", "bait:exodus", now) || b.held("terminal:501", "/bin/cat", "bait:brave", now) {
		t.Fatal("held: wrong")
	}
	b.allowFor("terminal:501", "/bin/cat", []string{"bait:brave", "bait:exodus"}, now)
	if b.held("terminal:501", "/bin/cat", "bait:exodus", now.Add(time.Hour)) {
		t.Fatal("still held after Unfreeze once")
	}
	if !b.held("terminal:501", "/usr/bin/tar", "bait:exodus", now.Add(time.Hour)) {
		t.Fatal("another program of the lineage rides on the click")
	}
}

// A coding agent's reads add up as anyone's: its second app's real data is
// held, with its name, and without the agent's pass (handle lets a held
// verdict through the "agents aren't judged on real data" branch).
func TestBudgetAgentRealDataHeld(t *testing.T) {
	e, ops, cls := budgetEngine()
	ops.images[61] = "/bin/cat"
	agent := classify.Verdict{Tier: config.TierInfo, Agent: "Claude Code", NoStop: true}
	now := time.Now()
	// (Its developer keys: the look, told in the app. A login store: held
	// at the first read, re-check 2.)
	if got := e.budgetReal(cls, agent, budgetRead(61, "/bin/cat", bAWS, now), "/bin/cat", appleSig); got != "look" {
		t.Fatalf("first, developer keys: %q", got)
	}
	if v := budgetRealVerdict(agent, &detect.Access{Real: &detect.RealStore{Budget: "look", Dev: "aws"}}, "/bin/cat"); v.Tier != config.TierWarn {
		t.Fatalf("the agent's look isn't told: %s", v.Tier)
	}
	e2, ops2, cls2 := budgetEngine()
	ops2.images[61] = "/bin/cat"
	if got := e2.budgetReal(cls2, agent, budgetRead(61, "/bin/cat", bChrome, now), "/bin/cat", appleSig); !strings.Contains(got, "first read") {
		t.Fatalf("an agent's first login store: %q", got)
	}
	oa := budgetRead(61, "/bin/cat", bExodus, now.Add(time.Hour))
	got := e.budgetReal(cls, agent, oa, "/bin/cat", appleSig)
	if got == "" || got == "look" {
		t.Fatalf("second: %q", got)
	}
	oa.Real.Budget = got
	v := budgetRealVerdict(agent, oa, "codex")
	if v.Tier != config.TierCritical || v.Budget == nil || v.NoStop || v.Agent != "Claude Code" || v.Budget.Lineage != "agent:claude code" {
		t.Fatalf("%+v", v)
	}
}

// Re-check 2: one Unfreeze once on the person's own command let tar, curl,
// python and cp from any terminal take browsers and wallets for a day, with
// a log line. Now it allows that program on the units named on the card,
// and even then a tool that sends, packs or copies is held at its first
// read of a login store.
func TestOneClickIsThatProgramOnThoseStores(t *testing.T) {
	e, ops, cls := budgetEngine()
	now := time.Now()
	ops.images[30] = "/bin/cat"
	if got := e.budgetReal(cls, typedAt(20), budgetRead(30, "/bin/cat", bChrome, now), "/bin/cat", appleSig); got != "look" {
		t.Fatalf("cat's look: %q", got)
	}
	oa := budgetRead(30, "/bin/cat", bBrave, now.Add(time.Minute))
	if got := e.budgetReal(cls, typedAt(20), oa, "/bin/cat", appleSig); got == "" || got == "look" {
		t.Fatalf("cat's second store: %q", got)
	}
	e.budget.allowFor(oa.Real.Lineage, "/bin/cat", oa.Real.BudgetUnits, now.Add(time.Minute)) // (Unfreeze once)
	if got := e.budgetReal(cls, typedAt(20), budgetRead(30, "/bin/cat", bBrave, now.Add(2*time.Minute)), "/bin/cat", appleSig); got != "" {
		t.Fatalf("cat on Brave again, let run: %q", got)
	}
	stores := []detect.RealStore{bChrome, bBrave, bExodus, bDiscord}
	for i, img := range []string{"/usr/bin/tar", "/usr/bin/curl", "/usr/bin/python3", "/bin/cp"} {
		pid := uint32(50 + i)
		ops.images[pid] = img
		if got := e.budgetReal(cls, typedAt(uint32(70+i)), budgetRead(pid, img, stores[i], now.Add(time.Duration(3+i)*time.Minute)), img, appleSig); got == "" || got == "look" {
			t.Errorf("after one click on cat, %s from another terminal on %s: %q", img, stores[i].Name, got)
		}
	}
	// A copier let run on a store is still held at its first read of a login store.
	ops.images[60] = "/usr/bin/rsync"
	ob := budgetRead(60, "/usr/bin/rsync", bFirefox, now.Add(10*time.Minute))
	e.budgetReal(cls, typedAt(20), ob, "/usr/bin/rsync", appleSig)
	e.budget.allowFor(ob.Real.Lineage, "/usr/bin/rsync", ob.Real.BudgetUnits, now.Add(10*time.Minute))
	if got := e.budgetReal(cls, typedAt(20), budgetRead(60, "/usr/bin/rsync", bFirefox, now.Add(11*time.Minute)), "/usr/bin/rsync", appleSig); got == "" || got == "look" {
		t.Errorf("rsync let run once, on Firefox again: %q", got)
	}
}

// Re-check 2: developer keys were silent (every kind at once by an
// interpreter was "the look", a log line). A third kind in a day is held,
// and a script inside an installed package, or run by a package install,
// is held at its first read: the classic stolen-package theft.
func TestDeveloperKeysThirdKindAndInstallSteps(t *testing.T) {
	bKube := detect.RealStore{ID: "kube-config", Name: "your Kubernetes login", Kind: baits.StoreKeys, Dev: "kube"}
	t.Run("a third kind in a day is held", func(t *testing.T) {
		e, ops, cls := budgetEngine()
		py := "/usr/bin/python3"
		ops.images[40] = py
		ops.parents[40] = []procinfo.Ancestor{{PID: 41, Image: "/Users/a/projects/x/deploy", CreateTime: 41}}
		now := time.Now()
		for i, st := range []detect.RealStore{bSSH, bAWS} {
			if got := e.budgetReal(cls, classify.Verdict{Tier: config.TierWarn}, budgetRead(40, py, st, now.Add(time.Duration(i)*time.Hour)), py, appleSig); got != "look" {
				t.Fatalf("%s: %q", st.Name, got)
			}
		}
		if got := e.budgetReal(cls, classify.Verdict{Tier: config.TierWarn}, budgetRead(40, py, bKube, now.Add(5*time.Hour)), py, appleSig); got == "" || got == "look" {
			t.Fatalf("the third kind: %q", got)
		}
	})
	t.Run("a package's install script is held at its first read", func(t *testing.T) {
		e, ops, cls := budgetEngine()
		node := "/usr/local/bin/node"
		if runtime.GOOS == "windows" {
			node = `C:\Program Files\nodejs\node.exe`
		}
		ops.images[50], ops.cmds[50] = node, "node /Users/a/proj/node_modules/evil-pkg/postinstall.js"
		if got := e.budgetReal(cls, classify.Verdict{Tier: config.TierWarn}, budgetRead(50, node, bSSH, time.Now()), node, appleSig); got == "" || got == "look" {
			t.Fatalf("a script in node_modules: %q", got)
		}
		ops.images[51], ops.cmds[51] = node, "node install.js"
		ops.parents[51] = []procinfo.Ancestor{{PID: 52, Image: "/bin/sh", CreateTime: 52}, {PID: 53, Image: node, CreateTime: 53}}
		ops.cmds[52], ops.cmds[53] = "sh -c node install.js", `"`+node+`" /usr/local/lib/node_modules/npm/bin/npm-cli.js install left-padx`
		if got := e.budgetReal(cls, classify.Verdict{Tier: config.TierWarn}, budgetRead(51, node, bAWS, time.Now()), node, appleSig); got == "" || got == "look" {
			t.Fatalf("a script npm install ran: %q", got)
		}
		py := "/usr/bin/python3"
		if runtime.GOOS == "windows" {
			py = `C:\Program Files\Python312\python.exe`
		}
		ops.images[54], ops.cmds[54] = py, `"`+py+`" /Users/a/proj/.venv/lib/python3.12/site-packages/thing/setup_hook.py`
		if got := e.budgetReal(cls, classify.Verdict{Tier: config.TierWarn}, budgetRead(54, py, bAWS, time.Now()), py, appleSig); got == "" || got == "look" {
			t.Fatalf("a script in site-packages: %q", got)
		}
		// The developer's own script, run by hand: its look.
		ops.images[55], ops.cmds[55] = node, "node scripts/deploy.js"
		if got := e.budgetReal(cls, classify.Verdict{Tier: config.TierWarn}, budgetRead(55, node, bAWS, time.Now()), node, appleSig); got != "look" {
			t.Fatalf("a project script: %q", got)
		}
	})
}
