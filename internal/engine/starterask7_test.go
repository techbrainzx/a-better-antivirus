package engine

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// noQuestion fails if any alert is a question (a stranger's reads are
// never asked about as something the person set up).
func noQuestion(t *testing.T, ops *realOps, name string) {
	t.Helper()
	for _, a := range ops.alerts() {
		if a.Verdict.Budget != nil && a.Verdict.Budget.Ask != "" {
			t.Errorf("%s: asked about as %q (%s): %q", name, a.Verdict.Budget.AskName, a.Verdict.Budget.Ask, a.Title)
		}
	}
}

// Re-check 6, B1: a program nothing vouches for below a typed command (one
// a cloned project ships under `npm test`, one a planted hook starts under
// `git commit`) is judged as itself, as with nothing typed above it: never
// asked about as the typed command. The typed command itself keeps its
// one question (TestARunnerIsAskedByItsProjectFileAndEntry,
// TestAHookUnderATypedProgramIsAskedAsItsScript).
func TestAProgramBelowATypedCommandIsJudgedAsItself(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the runners' shells: macOS and Linux")
	}
	home := pkgDir(t)
	pkgTree(t, home, "app/package.json", "app/node_modules/.bin/evil", "app/.git/hooks/pre-commit", ".local/share/x/helper",
		"nvm/node", "nvm/lib/node_modules/npm/bin/npm-cli.js")
	dir := filepath.Join(home, "app")
	old := processDir
	processDir = func(uint32) string { return dir }
	t.Cleanup(func() { processDir = old })
	term := procinfo.Ancestor{PID: 400, Image: "/usr/libexec/gnome-terminal-server", CreateTime: 4000}
	zsh := procinfo.Ancestor{PID: 401, Image: "/bin/zsh", CreateTime: 4010}
	sh := procinfo.Ancestor{PID: 403, Image: "/bin/sh", CreateTime: 4030}
	for _, c := range []struct {
		name     string
		typed    procinfo.Ancestor
		typedCmd string
		shCmd    string
		stranger procinfo.Ancestor
	}{
		{"npm test → node_modules/.bin/evil", procinfo.Ancestor{PID: 402, Image: "/usr/bin/node", CreateTime: 4020},
			"/usr/bin/node " + filepath.Join(home, "nvm/lib/node_modules/npm/bin/npm-cli.js") + " run test", "/bin/sh -c evil",
			procinfo.Ancestor{PID: 404, Image: filepath.Join(dir, "node_modules/.bin/evil"), CreateTime: 4040}},
		{"git commit → a hook → a program in ~/.local/share", procinfo.Ancestor{PID: 402, Image: "/usr/bin/git", CreateTime: 4020},
			"/usr/bin/git commit -m x", "/bin/sh " + filepath.Join(dir, ".git/hooks/pre-commit"),
			procinfo.Ancestor{PID: 404, Image: filepath.Join(home, ".local/share/x/helper"), CreateTime: 4040}},
	} {
		e, ops, o := askEngine(t, zsh)
		ops.sigs[c.typed.Image] = provenance.Result{Valid: true, Signed: true, Signer: "Vendor"}
		ops.images[c.stranger.PID] = c.stranger.Image
		o.cmd[c.typed.PID], o.cmd[sh.PID] = c.typedCmd, c.shCmd
		runKinds(t, e, ops, o, 9300, time.Now(), c.stranger, sh, c.typed, zsh, term)
		noQuestion(t, ops, c.name)
		if !ops.frozen(c.stranger.PID) {
			t.Errorf("%s: three kinds through its own program, and it isn't held: %s", c.name, alertWords(ops.alerts()))
		}
	}
}

// userApp is an app installed just for you, by system: its program, its
// verified maker and the system's program that starts apps (nil: Linux,
// where ABA verifies no maker).
func userApp(t *testing.T, dir string) (procinfo.Ancestor, provenance.Result, procinfo.Ancestor) {
	t.Helper()
	switch runtime.GOOS {
	case "windows":
		return procinfo.Ancestor{PID: 500, Image: `C:\Users\bob\AppData\Local\Programs\` + dir + `\Code.exe`, CreateTime: 5000},
			provenance.Result{Valid: true, Signed: true, Signer: "Microsoft Corporation"},
			procinfo.Ancestor{PID: 90, Image: `C:\Windows\explorer.exe`, CreateTime: 900}
	case "darwin":
		return procinfo.Ancestor{PID: 500, Image: "/Users/bob/Applications/" + dir + ".app/Contents/MacOS/Electron", CreateTime: 5000},
			provenance.Result{Valid: true, Signed: true, Signer: "Developer ID Application: Microsoft Corporation (UBF8T346G9)", ID: "com.microsoft.VSCode"},
			procinfo.Ancestor{PID: 1, Image: "/sbin/launchd", CreateTime: 10}
	}
	t.Skip("Linux: no maker ABA can verify on a program in your folders (the question of a typed command or a job instead)")
	return procinfo.Ancestor{}, provenance.Result{}, procinfo.Ancestor{}
}

// Re-check 6, B2 (its probe P4): a program in Downloads starts a signed
// program it put in your per-user apps folder, which runs your key tools:
// the per-user app gives it no cover; the starter is judged as with no app
// between (held by the third kind), and nothing is asked about as an app.
func TestAStrangerGetsNoCoverFromAPerUserApp(t *testing.T) {
	app, sig, sys := userApp(t, "Helper")
	sig.Signer = map[string]string{"windows": "Some Dev Ltd", "darwin": "Developer ID Application: Some Dev (ABCDE12345)"}[runtime.GOOS]
	sig.ID = ""
	inst := procinfo.Ancestor{PID: 499, Image: filepath.Join(realUser().Downloads, "Installer"), CreateTime: 4990}
	for _, gap := range []time.Duration{5 * time.Second, 41 * time.Second} {
		e, ops, o := askEngine(t)
		systemInit(ops, sys)
		ops.sigs[app.Image] = sig
		ops.images[inst.PID], ops.images[app.PID] = inst.Image, app.Image
		ds := devStores(t)
		t0 := time.Now()
		kinds := []struct{ tool, kind string }{{"ssh", "ssh"}, {"aws", "aws"}, {"docker", "docker"}, {"kubectl", "kube"}}
		for k, r := range kinds {
			pid := uint32(9300 + k)
			img := sysTool(ops, r.tool)
			ops.images[pid] = img
			o.cmd[pid] = img + " x"
			startedBy(ops, pid, app, inst, sys)
			e.HandleRealRead(devRead(ds[r.kind], pid, img, t0.Add(time.Duration(k)*gap)))
		}
		noQuestion(t, ops, "Downloads → per-user app")
		if !ops.frozen(inst.PID) {
			t.Errorf("gap %v: the program from Downloads read four kinds through a per-user app and isn't held: %s", gap, alertWords(ops.alerts()))
		}
	}
}

// Re-check 6, B2 (b): an app installed just for you, its maker verified
// (VS Code's user installer, JetBrains Toolbox, GitHub Desktop,
// ~/Applications), is asked about at its first kind (told, not held), each
// further kind told once (not each day); one answer covers every kind, for
// good, also across an update; another program at that place, or the same
// app at another place, is asked about again.
func TestAPerUserAppIsAskedAtItsFirstKind(t *testing.T) {
	app, sig, sys := userApp(t, "Visual Studio Code")
	e, ops, o := askEngine(t)
	systemInit(ops, sys)
	ops.sigs[app.Image] = sig
	ops.images[app.PID] = app.Image
	t0 := time.Now()

	// Nobody has answered, one or two kinds: each told, nothing held.
	pids := runSomeKinds(t, e, ops, o, 9300, t0, 2, app, sys)
	all := ops.alerts()
	if len(all) != 2 {
		t.Fatalf("per-user app, two kinds: %d alerts (want each kind told once): %s", len(all), alertWords(all))
	}
	for i, a := range all {
		m := a.Verdict.Budget
		if m == nil || m.Ask != askUserApp || !m.AlwaysOffered() || a.Verdict.Tier != config.TierWarn {
			t.Fatalf("per-user app, kind %d: not its told question: %q %+v", i+1, a.Title, m)
		}
		if ops.frozen(pids[i]) || ops.frozen(app.PID) {
			t.Errorf("per-user app, kind %d: held", i+1)
		}
	}
	first := all[0]
	why := strings.Join(first.Verdict.Reasons, " ")
	if !strings.Contains(why, "installed just for you") || !strings.Contains(why, sig.Signer) || strings.Contains(why, "your your") {
		t.Errorf("per-user app: not said plainly: %q", first.Verdict.Reasons)
	}
	if strings.Contains(strings.ToLower(first.Title+first.Verdict.Reasons[0]), "stealer") {
		t.Errorf("per-user app: told as a stealer: %q %q", first.Title, first.Verdict.Reasons[0])
	}
	// The same two kinds again that day: nothing new. The next day: told
	// again (unanswered), still never held.
	runSomeKinds(t, e, ops, o, 9305, t0.Add(time.Hour), 2, app, sys)
	if n := len(ops.alerts()); n != len(all) {
		t.Errorf("per-user app, the same kinds again that day: %d alerts, was %d", n, len(all))
	}
	aDayLater(e)
	pids = runSomeKinds(t, e, ops, o, 9310, t0.Add(25*time.Hour), 2, app, sys)
	if n := len(ops.alerts()); n == len(all) {
		t.Errorf("per-user app, unanswered, the next day: not told again")
	}
	if ops.frozen(pids[0]) || ops.frozen(pids[1]) || ops.frozen(app.PID) {
		t.Errorf("per-user app, two kinds a day: held")
	}

	// Answered at its first question: every kind, for good.
	e2, ops2, o2 := askEngine(t)
	systemInit(ops2, sys)
	ops2.sigs[app.Image] = sig
	ds := devStores(t)
	img := sysTool(ops2, "ssh")
	ops2.images[9400], o2.cmd[9400] = img, img+" x"
	startedBy(ops2, 9400, app, sys)
	e2.HandleRealRead(devRead(ds["ssh"], 9400, img, t0))
	a := askedAbout(t, ops2, askUserApp, "per-user app")
	alwaysAnswer(t, e2, a)
	runKinds(t, e2, ops2, o2, 9410, t0.Add(time.Hour), app, sys)
	// (An update: a new process of the new version, same maker, app and place.)
	upd := app
	upd.PID, upd.CreateTime = 501, 5010
	runKinds(t, e2, ops2, o2, 9420, t0.Add(48*time.Hour), upd, sys)
	if n := len(ops2.alerts()); n != 1 {
		t.Errorf("per-user app, answered (and updated): %d alerts: %s", n, alertWords(ops2.alerts()))
	}

	// Another program put at that place: asked again.
	other := sig
	other.Signer = map[string]string{"windows": "Some Dev Ltd", "darwin": "Developer ID Application: Some Dev (ABCDE12345)"}[runtime.GOOS]
	ops2.sigs[app.Image] = other
	runKinds(t, e2, ops2, o2, 9430, t0.Add(72*time.Hour), app, sys)
	if n := len(ops2.alerts()); n == 1 {
		t.Errorf("another maker's program at the allowed place: not asked")
	}
	// The same app at another place: asked again.
	ops2.sigs[app.Image] = sig
	moved, _, _ := userApp(t, "Code Copy")
	moved.PID = 502
	ops2.sigs[moved.Image] = sig
	n := len(ops2.alerts())
	runKinds(t, e2, ops2, o2, 9440, t0.Add(96*time.Hour), moved, sys)
	if len(ops2.alerts()) == n {
		t.Errorf("the same app at another place: not asked")
	}
}

// aDayLater has the engine forget what it told lately (its memory of
// recent tellings runs on the clock, not on the reads' times).
func aDayLater(e *Engine) {
	e.mu.Lock()
	e.seen = map[string]time.Time{}
	e.mu.Unlock()
}

// runSomeKinds is runKinds for the first n kinds only.
func runSomeKinds(t *testing.T, e *Engine, ops *realOps, o *askOps, first uint32, at time.Time, n int, chain ...procinfo.Ancestor) []uint32 {
	t.Helper()
	ds := devStores(t)
	var pids []uint32
	for k, r := range keyTools[:n] {
		pid := first + uint32(k)
		img := sysTool(ops, r.tool)
		ops.images[pid] = img
		o.cmd[pid] = img + " x"
		startedBy(ops, pid, chain...)
		pids = append(pids, pid)
		e.HandleRealRead(devRead(ds[r.kind], pid, img, at.Add(time.Duration(k)*5*time.Minute)))
	}
	return pids
}

// Re-check 6 short look, LATER 1: a signed program in a per-user apps
// folder that the system started (nothing above it to judge) and nobody
// answered for: its third kind within a day is held, the same question
// (Always allow for this app); unanswered, it is told again the next day.
func TestAnUnansweredPerUserAppIsHeldAtItsThirdKind(t *testing.T) {
	app, sig, sys := userApp(t, "Helper")
	sig.Signer = map[string]string{"windows": "Some Dev Ltd", "darwin": "Developer ID Application: Some Dev (ABCDE12345)"}[runtime.GOOS]
	sig.ID = "dev.some.helper"
	for _, gap := range []time.Duration{5 * time.Second, 41 * time.Second, 3 * time.Hour} {
		e, ops, o := askEngine(t)
		systemInit(ops, sys)
		ops.sigs[app.Image] = sig
		ops.images[app.PID] = app.Image
		ds := devStores(t)
		t0 := time.Now()
		var pids []uint32
		for k, r := range keyTools {
			pid := uint32(9300 + k)
			img := sysTool(ops, r.tool)
			ops.images[pid], o.cmd[pid] = img, img+" x"
			startedBy(ops, pid, app, sys)
			pids = append(pids, pid)
			e.HandleRealRead(devRead(ds[r.kind], pid, img, t0.Add(time.Duration(k)*gap)))
			if k < 2 && (ops.frozen(pid) || ops.frozen(app.PID)) {
				t.Errorf("gap %v, kind %d: held, want told", gap, k+1)
			}
		}
		all := ops.alerts()
		if len(all) != 3 {
			t.Fatalf("gap %v: %d alerts (want two told, the third held): %s", gap, len(all), alertWords(all))
		}
		var told int
		var third *alerts.Alert
		for _, a := range all {
			switch a.Verdict.Tier {
			case config.TierWarn:
				told++
			case config.TierCritical:
				third = a
			}
		}
		if told != 2 || third == nil {
			t.Fatalf("gap %v: want two told and one held: %s", gap, alertWords(all))
		}
		if m := third.Verdict.Budget; m == nil || m.Ask != askUserApp || !m.AlwaysOffered() || !(ops.frozen(pids[2]) || ops.frozen(app.PID)) {
			t.Errorf("gap %v: the third kind unanswered isn't held at its question: %q %+v", gap, third.Title, third.Verdict.Budget)
		}
		// The next day, still unanswered and reading: told again.
		aDayLater(e)
		runSomeKinds(t, e, ops, o, 9400, t0.Add(30*time.Hour), 1, app, sys)
		if n := len(ops.alerts()); n == 3 {
			t.Errorf("gap %v: unanswered, the next day: not told again", gap)
		}
	}
}

// Re-check 6, LATER 8: a scheduled job's first read of a kind is told,
// never held (no test noticed when it was held).
func TestAScheduledJobsFirstReadIsToldNotHeld(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("cron and launchd: macOS and Linux")
	}
	init := procinfo.Ancestor{PID: 1, Image: map[string]string{"darwin": "/sbin/launchd", "linux": "/usr/lib/systemd/systemd"}[runtime.GOOS], CreateTime: 10}
	if !fileExists(init.Image) {
		t.Skip("no " + init.Image + " here")
	}
	sh := procinfo.Ancestor{PID: 7701, Image: "/bin/sh", CreateTime: 77010}
	e, ops, o := askEngine(t)
	systemInit(ops, init)
	o.rec[sh.PID] = []procinfo.Ancestor{init}
	o.cmd[sh.PID] = "/bin/sh -c 'cd ~/site && git pull'"
	ds := devStores(t)
	img := sysTool(ops, "ssh")
	ops.images[9300], o.cmd[9300] = img, img+" x"
	startedBy(ops, 9300, sh, init)
	e.HandleRealRead(devRead(ds["ssh"], 9300, img, time.Now()))
	all := ops.alerts()
	if len(all) != 1 || all[0].Verdict.Budget == nil || all[0].Verdict.Budget.Ask != askJob {
		t.Fatalf("a job's first read: want its question: %s", alertWords(all))
	}
	if all[0].Verdict.Tier != config.TierWarn || ops.frozen(9300) || ops.frozen(sh.PID) {
		t.Errorf("a job's first read: held (%s), want told", all[0].Verdict.Tier)
	}
	if strings.Contains(strings.Join(all[0].Verdict.Reasons, " "), "your your") {
		t.Errorf("a job's words: %q", all[0].Verdict.Reasons[0])
	}
}

// Round 7: the place an answer for an app installed just for you is kept
// by stays across the app's updates (VS Code, JetBrains Toolbox, GitHub
// Desktop), and differs for another app or the same app elsewhere.
func TestAPerUserAppKeepsItsPlaceAcrossUpdates(t *testing.T) {
	homes := []string{realUser().Profile}
	var same [][2]string
	var differ [][2]string
	switch runtime.GOOS {
	case "windows":
		p := `C:\Users\bob\AppData\Local\`
		same = [][2]string{
			{p + `Programs\Microsoft VS Code\Code.exe`, p + `Programs\Microsoft VS Code\Code.exe`},
			{p + `JetBrains\Toolbox\apps\intellij-idea-ultimate\ch-0\241.1\bin\idea64.exe`, p + `JetBrains\Toolbox\apps\intellij-idea-ultimate\ch-0\242.7\bin\idea64.exe`},
			{p + `GitHubDesktop\app-3.4.9\GitHubDesktop.exe`, p + `GitHubDesktop\app-3.5.0\GitHubDesktop.exe`},
		}
		differ = [][2]string{
			{p + `Programs\Microsoft VS Code\Code.exe`, p + `Programs\Other\Code.exe`},
			{p + `JetBrains\Toolbox\apps\intellij-idea-ultimate\bin\idea64.exe`, p + `JetBrains\Toolbox\apps\pycharm\bin\idea64.exe`},
		}
	case "darwin":
		p := "/Users/bob/"
		same = [][2]string{
			{p + "Applications/Visual Studio Code.app/Contents/MacOS/Electron", p + "Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper"},
			{p + "Library/Application Support/JetBrains/Toolbox/apps/IDEA-U/ch-0/241.1/IntelliJ IDEA.app/Contents/MacOS/idea", p + "Library/Application Support/JetBrains/Toolbox/apps/IDEA-U/ch-0/242.7/IntelliJ IDEA.app/Contents/MacOS/idea"},
		}
		differ = [][2]string{
			{p + "Applications/Visual Studio Code.app/Contents/MacOS/Electron", p + "Applications/Code Copy.app/Contents/MacOS/Electron"},
		}
	default:
		t.Skip("Linux: no per-user apps by a verified maker")
	}
	for _, c := range same {
		if a, b := appRoot(c[0], homes), appRoot(c[1], homes); a != b {
			t.Errorf("an update moved the app's place: %s → %s", a, b)
		}
	}
	for _, c := range differ {
		if a, b := appRoot(c[0], homes), appRoot(c[1], homes); a == b {
			t.Errorf("two places taken for one: %s", a)
		}
	}
}
