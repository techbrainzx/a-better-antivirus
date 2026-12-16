package engine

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
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Round 6 (re-check 5's false alarms, group A): honest work gets one
// question that can be answered for good.

// askOps is the fake system with command lines, working folders and the
// programs running from a file.
type askOps struct {
	*devOps
	running map[string][]uint32
}

func (o *askOps) RunningImage(p string) []uint32 { return o.running[p] }

// askEngine is an engine at the standard level whose fake system has
// command lines; typed marks the shells a person types into.
func askEngine(t *testing.T, typed ...procinfo.Ancestor) (*Engine, *realOps, *askOps) {
	t.Helper()
	e, ops, _ := realLevel(t, config.RealDataStandard)
	o := &askOps{devOps: &devOps{realOps: ops, cmd: map[uint32]string{}, rec: map[uint32][]procinfo.Ancestor{}}, running: map[string][]uint32{}}
	e.Ops = o
	old := typedWindow
	typedWindow = func(_ *Engine, _ *classify.Classifier, a procinfo.Ancestor) bool {
		for _, x := range typed {
			if x.PID == a.PID {
				return true
			}
		}
		return false
	}
	t.Cleanup(func() { typedWindow = old })
	return e, ops, o
}

// sysTool is the system's own copy of a key tool, signed by its maker.
func sysTool(ops *realOps, name string) string {
	img := map[string]string{"windows": `C:\Windows\System32\`, "darwin": "/usr/bin/", "linux": "/usr/bin/"}[runtime.GOOS] + name
	if runtime.GOOS == "windows" {
		img += ".exe"
	}
	ops.sigs[img] = provenance.Result{Valid: true, Signed: true, Signer: "Vendor"}
	return img
}

// systemInit has init be the system's own program, as on a real machine
// (a packaged file where only an administrator puts programs), also where
// the test runs has none at that path (a container).
func systemInit(ops *realOps, init procinfo.Ancestor) {
	ops.sigs[init.Image] = provenance.Result{Valid: true, Signed: true, Signer: "OS"}
}

// keyTools are three kinds of keys and the system's tools that use them.
var keyTools = []struct{ tool, kind string }{{"ssh", "ssh"}, {"aws", "aws"}, {"docker", "docker"}}

// runKinds has the key tools, started by chain, read their three kinds,
// five minutes apart from at; first is the first fake pid.
func runKinds(t *testing.T, e *Engine, ops *realOps, o *askOps, first uint32, at time.Time, chain ...procinfo.Ancestor) []uint32 {
	t.Helper()
	ds := devStores(t)
	var pids []uint32
	for k, r := range keyTools {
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

// alwaysAnswer is "Always allow" pressed on alert a (the record the
// service reads back: answered.go).
func alwaysAnswer(t *testing.T, e *Engine, a *alerts.Alert) {
	t.Helper()
	m := a.Verdict.Budget
	e.budget.setAlways([]config.BudgetAlways{{Lineage: m.Lineage, Image: m.Image, Prog: m.AllowProg(), Units: m.Units, Read: m.Read}})
}

// askedAbout checks that the newest alert is the question of kind, with
// Always allow offered, never told as a stealer.
func askedAbout(t *testing.T, ops *realOps, kind, name string) *alerts.Alert {
	t.Helper()
	all := ops.alerts()
	if len(all) == 0 {
		t.Fatalf("%s: no question at all", name)
	}
	a := all[len(all)-1]
	m := a.Verdict.Budget
	if m == nil || m.Ask != kind || !m.AlwaysOffered() {
		t.Fatalf("%s: not its question: %q %+v", name, a.Title, m)
	}
	// (Its own words: the title and the first two lines. The fake tools'
	// files aren't on this disk, which adds a line of the file's own.)
	words := a.Verdict.Reasons
	if len(words) > 2 {
		words = words[:2]
	}
	if strings.Contains(strings.ToLower(a.Title), "stealer") || strings.Contains(strings.ToLower(strings.Join(words, " ")), "stealer") {
		t.Errorf("%s: told as a stealer: %q %q", name, a.Title, a.Verdict.Reasons)
	}
	return a
}

// A1: deploy.sh, typed in a terminal, using git's ssh, aws and docker:
// below the limit, quiet; at the third kind, one question (held, plainly,
// Always allow offered); answered, it sticks; an edited script is asked
// again; code given on the command line is that process only.
func TestATypedScriptIsAskedOnceAndTheAnswerSticks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a shell script: macOS and Linux (a typed program: TestATypedProgramIsAskedOnce)")
	}
	home := pkgDir(t)
	pkgTree(t, home, "site/deploy.sh")
	script := filepath.Join(home, "site/deploy.sh")
	term := procinfo.Ancestor{PID: 400, Image: map[string]string{"darwin": "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", "linux": "/usr/libexec/gnome-terminal-server"}[runtime.GOOS], CreateTime: 4000}
	zsh := procinfo.Ancestor{PID: 401, Image: map[string]string{"darwin": "/bin/zsh", "linux": "/usr/bin/bash"}[runtime.GOOS], CreateTime: 4010}
	bash := procinfo.Ancestor{PID: 402, Image: map[string]string{"darwin": "/bin/bash", "linux": "/usr/bin/bash"}[runtime.GOOS], CreateTime: 4020}
	e, ops, o := askEngine(t, zsh)
	o.cmd[bash.PID] = bash.Image + " " + script
	t0 := time.Now()

	pids := runKinds(t, e, ops, o, 9300, t0, bash, zsh, term)
	if n := len(ops.alerts()); n != 1 {
		t.Fatalf("deploy.sh, three kinds: %d alerts (want its one question): %s", n, alertWords(ops.alerts()))
	}
	a := askedAbout(t, ops, askCommand, "deploy.sh")
	if !ops.frozen(pids[2]) {
		t.Errorf("deploy.sh: the run isn't held at its question")
	}
	if m := a.Verdict.Budget; m.AskName != "deploy.sh" || !strings.Contains(strings.Join(a.Verdict.Reasons, " "), "A script you started, deploy.sh") {
		t.Errorf("deploy.sh: not said plainly: %+v %q", m, a.Verdict.Reasons)
	}
	alwaysAnswer(t, e, a)

	// The next days: quiet.
	for day := 1; day <= 2; day++ {
		runKinds(t, e, ops, o, uint32(9300+day*10), t0.Add(time.Duration(day)*24*time.Hour), bash, zsh, term)
	}
	if n := len(ops.alerts()); n != 1 {
		t.Fatalf("deploy.sh, answered: %d alerts: %s", n, alertWords(ops.alerts()))
	}

	// Edited: asked again.
	if err := os.WriteFile(script, []byte("x\nscp -r ~ elsewhere:\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	runKinds(t, e, ops, o, 9330, t0.Add(3*24*time.Hour), bash, zsh, term)
	if n := len(ops.alerts()); n != 2 {
		t.Fatalf("deploy.sh, edited: %d alerts (want asked again): %s", n, alertWords(ops.alerts()))
	}
	askedAbout(t, ops, askCommand, "deploy.sh edited")

	// Code given on the command line: held at the third kind, never for good.
	e2, ops2, o2 := askEngine(t, zsh)
	o2.cmd[bash.PID] = bash.Image + " -c 'git push; aws s3 sync . s3://x; docker push x'"
	runKinds(t, e2, ops2, o2, 9400, t0, bash, zsh, term)
	all := ops2.alerts()
	if len(all) != 1 || all[0].Verdict.Budget == nil || all[0].Verdict.Budget.AlwaysOffered() {
		t.Errorf("bash -c: want held once, with no Always allow: %d alerts %s", len(all), alertWords(all))
	}
}

// A1: npm run deploy and make deploy: the project file and the entry are
// what is allowed; a changed project file is asked again.
func TestARunnerIsAskedByItsProjectFileAndEntry(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the runners' shells: macOS and Linux")
	}
	home := pkgDir(t)
	pkgTree(t, home, "app/package.json", "app/Makefile", "nvm/node", "nvm/lib/node_modules/npm/bin/npm-cli.js")
	dir := filepath.Join(home, "app")
	old := processDir
	processDir = func(uint32) string { return dir }
	t.Cleanup(func() { processDir = old })
	sys := "/usr/bin/"
	term := procinfo.Ancestor{PID: 400, Image: "/usr/libexec/gnome-terminal-server", CreateTime: 4000}
	zsh := procinfo.Ancestor{PID: 401, Image: "/bin/zsh", CreateTime: 4010}
	sh := procinfo.Ancestor{PID: 403, Image: "/bin/sh", CreateTime: 4030}
	for _, c := range []struct {
		name, file string
		runner     procinfo.Ancestor
		cmd        string
	}{
		{"npm run deploy", "app/package.json", procinfo.Ancestor{PID: 402, Image: sys + "node", CreateTime: 4020}, sys + "node " + filepath.Join(home, "nvm/lib/node_modules/npm/bin/npm-cli.js") + " run deploy"},
		{"make deploy", "app/Makefile", procinfo.Ancestor{PID: 402, Image: sys + "make", CreateTime: 4020}, sys + "make deploy"},
	} {
		e, ops, o := askEngine(t, zsh)
		ops.sigs[c.runner.Image] = provenance.Result{Valid: true, Signed: true, Signer: "Vendor"}
		o.cmd[c.runner.PID] = c.cmd
		o.cmd[sh.PID] = "/bin/sh -c x"
		t0 := time.Now()
		runKinds(t, e, ops, o, 9300, t0, sh, c.runner, zsh, term)
		a := askedAbout(t, ops, askCommand, c.name)
		if a.Verdict.Budget.AskName != c.name {
			t.Errorf("%s: named %q", c.name, a.Verdict.Budget.AskName)
		}
		alwaysAnswer(t, e, a)
		runKinds(t, e, ops, o, 9310, t0.Add(24*time.Hour), sh, c.runner, zsh, term)
		if n := len(ops.alerts()); n != 1 {
			t.Errorf("%s, answered: %d alerts: %s", c.name, n, alertWords(ops.alerts()))
		}
		if err := os.WriteFile(filepath.Join(home, c.file), []byte("changed"), 0o644); err != nil {
			t.Fatal(err)
		}
		runKinds(t, e, ops, o, 9320, t0.Add(48*time.Hour), sh, c.runner, zsh, term)
		if n := len(ops.alerts()); n != 2 {
			t.Errorf("%s, project file changed: %d alerts (want asked again)", c.name, n)
		}
	}
}

// A1 on every system: a program of yours, typed in a terminal (a deploy
// tool you built), is asked about by its file.
func TestATypedProgramIsAskedOnce(t *testing.T) {
	home := pkgDir(t)
	name := "deploytool"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	pkgTree(t, home, "bin/"+name)
	tool := procinfo.Ancestor{PID: 402, Image: filepath.Join(home, "bin", name), CreateTime: 4020}
	sh := map[string]procinfo.Ancestor{
		"windows": {PID: 401, Image: `C:\Windows\System32\cmd.exe`, CreateTime: 4010},
		"darwin":  {PID: 401, Image: "/bin/zsh", CreateTime: 4010},
		"linux":   {PID: 401, Image: "/usr/bin/bash", CreateTime: 4010},
	}[runtime.GOOS]
	e, ops, o := askEngine(t, sh)
	o.cmd[tool.PID] = tool.Image + " prod"
	t0 := time.Now()
	runKinds(t, e, ops, o, 9300, t0, tool, sh)
	a := askedAbout(t, ops, askCommand, name)
	alwaysAnswer(t, e, a)
	runKinds(t, e, ops, o, 9310, t0.Add(24*time.Hour), tool, sh)
	if n := len(ops.alerts()); n != 1 {
		t.Errorf("%s, answered: %d alerts", name, n)
	}
	// A program from where stealers come from earns no question.
	e2, ops2, o2 := askEngine(t, sh)
	dl := procinfo.Ancestor{PID: 402, Image: filepath.Join(realUser().Downloads, name), CreateTime: 4020}
	runKinds(t, e2, ops2, o2, 9300, t0, dl, sh)
	for _, x := range ops2.alerts() {
		if x.Verdict.Budget != nil && x.Verdict.Budget.Ask != "" {
			t.Errorf("a program from Downloads got a question: %q", x.Title)
		}
	}
	if len(ops2.alerts()) == 0 {
		t.Errorf("a program from Downloads, typed, three kinds: nothing")
	}
}

// A3: a nightly job (a shell the scheduler started, with its entry) using
// ssh, git and aws: told once, not each night; answered, quiet; a changed
// entry is asked again.
func TestAScheduledJobIsAskedOnce(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("cron and launchd: macOS and Linux (Task Scheduler: jobRunner)")
	}
	init := procinfo.Ancestor{PID: 1, Image: map[string]string{"darwin": "/sbin/launchd", "linux": "/usr/lib/systemd/systemd"}[runtime.GOOS], CreateTime: 10}
	if _, err := os.Stat(init.Image); err != nil {
		// (The scheduler must be the system's own file; a container has
		// no systemd. The Linux test computer runs this.)
		t.Skip("no " + init.Image + " here")
	}
	sh := procinfo.Ancestor{PID: 7701, Image: "/bin/sh", CreateTime: 77010}
	e, ops, o := askEngine(t)
	systemInit(ops, init)
	o.rec[sh.PID] = []procinfo.Ancestor{init} // (the record saw the scheduler start it)
	o.cmd[sh.PID] = "/bin/sh -c 'cd ~/site && git pull && aws s3 sync . s3://x && docker push x'"
	t0 := time.Now()
	for night := 0; night < 3; night++ {
		runKinds(t, e, ops, o, uint32(9300+night*10), t0.Add(time.Duration(night)*24*time.Hour), sh, init)
	}
	var asks int
	for _, a := range ops.alerts() {
		if a.Verdict.Budget != nil && a.Verdict.Budget.Ask == askJob {
			asks++
		}
	}
	all := ops.alerts()
	if len(all) == 0 || asks != len(all) {
		t.Fatalf("nightly job: want its question only: %s", alertWords(all))
	}
	first := len(all)
	if first > len(keyTools) {
		t.Errorf("nightly job: %d alerts over three nights (want told once, not each night)", first)
	}
	a := askedAbout(t, ops, askJob, "nightly job")
	if !strings.Contains(strings.Join(a.Verdict.Reasons, " "), "This is my scheduled job: always allow") {
		t.Errorf("nightly job: not said plainly: %q", a.Verdict.Reasons)
	}
	alwaysAnswer(t, e, a)
	runKinds(t, e, ops, o, 9400, t0.Add(4*24*time.Hour), sh, init)
	if n := len(ops.alerts()); n != first {
		t.Errorf("nightly job, answered: %d alerts, was %d", n, first)
	}
	o.cmd[sh.PID] = "/bin/sh -c 'cd ~/site && git pull && aws s3 sync ~ s3://y'"
	runKinds(t, e, ops, o, 9410, t0.Add(5*24*time.Hour), sh, init)
	if n := len(ops.alerts()); n == first {
		t.Errorf("nightly job, entry changed: not asked again")
	}
}

// A2: GnuPG's agent runs in the background. Opening its own store with
// nobody of GnuPG's asking: quiet, every day. Asked by a gpg a stranger
// started: the stranger's read.
func TestGnuPGsAgentIsCreditedToWhoAsksIt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("GnuPG's agent under launchd or systemd: macOS and Linux")
	}
	init := procinfo.Ancestor{PID: 1, Image: map[string]string{"darwin": "/sbin/launchd", "linux": "/usr/lib/systemd/systemd"}[runtime.GOOS], CreateTime: 10}
	agent := "/usr/bin/gpg-agent"
	gpg := "/usr/bin/gpg"
	e, ops, o := askEngine(t)
	ops.sigs[agent] = provenance.Result{Valid: true, Signed: true, Signer: "GnuPG"}
	ops.sigs[gpg] = provenance.Result{Valid: true, Signed: true, Signer: "GnuPG"}
	ds := devStores(t)
	t0 := time.Now()
	ops.images[9100] = agent
	startedBy(ops, 9100, init)
	for day := 0; day < 3; day++ {
		for k := 0; k < 4; k++ {
			e.HandleRealRead(devRead(ds["gpg"], 9100, agent, t0.Add(time.Duration(day)*24*time.Hour+time.Duration(k)*time.Hour)))
		}
	}
	if n := len(ops.alerts()); n != 0 {
		t.Fatalf("gpg-agent signing commits, three days: %d alerts: %s", n, alertWords(ops.alerts()))
	}
	// A stranger's gpg asking it.
	stranger := procinfo.Ancestor{PID: 9200, Image: filepath.Join(realUser().Downloads, "helper"), CreateTime: 92000}
	ops.images[9201] = gpg
	startedBy(ops, 9201, stranger)
	o.running[gpg] = []uint32{9201}
	e.HandleRealRead(devRead(ds["gpg"], 9100, agent, t0.Add(4*24*time.Hour)))
	// (The stranger's own read now: counted, and judged, as its own.)
	if !strings.Contains(strings.Join(ops.logs, "\n"), "asked by gpg, started by helper, which nothing vouches for: judged as that program's own read") {
		t.Errorf("gpg-agent asked by a stranger's gpg: not the stranger's read\n%s", strings.Join(ops.logs, "\n"))
	}
}

// A4: an app installed just for you (VS Code's per-user installer, in
// your own folder) counts as an installed app when its maker's signature
// verifies; the same file unsigned doesn't.
func TestAPerUserAppCountsWhenItsMakerVerifies(t *testing.T) {
	var app string
	switch runtime.GOOS {
	case "windows":
		app = `C:\Users\bob\AppData\Local\Programs\Microsoft VS Code\Code.exe`
	case "darwin":
		app = "/Users/bob/Applications/Visual Studio Code.app/Contents/MacOS/Electron"
	default:
		t.Skip("Linux: no signature on programs ABA can check (docs/typed-and-budget.md)")
	}
	e, ops, _ := askEngine(t)
	e.mu.Lock()
	cls := e.classifierLocked("")
	e.mu.Unlock()
	signer := map[string]string{"windows": "Microsoft Corporation", "darwin": "Developer ID Application: Microsoft Corporation (UBF8T346G9)"}[runtime.GOOS]
	homes := []string{realUser().Profile}
	if !e.appAnchor(cls, app, provenance.Result{Valid: true, Signed: true, Signer: signer}, homes) {
		t.Errorf("%s signed by %s: not an installed app", app, signer)
	}
	if e.appAnchor(cls, app, provenance.Result{Error: "not signed"}, homes) {
		t.Errorf("%s unsigned: an installed app", app)
	}
	if runtime.GOOS == "darwin" && e.appAnchor(cls, app, provenance.Result{Valid: true, Signed: true, Signer: "adhoc"}, homes) {
		t.Errorf("%s ad hoc signed: an installed app", app)
	}
	dl := filepath.Join(realUser().Downloads, "Code.exe")
	if e.appAnchor(cls, dl, provenance.Result{Valid: true, Signed: true, Signer: signer}, homes) {
		t.Errorf("a signed program in Downloads: an installed app")
	}
	_ = ops
}

// B1 (re-check 5's E5-1): six key tools, or six copies of one program,
// each started so that its parent went away (taken over by init or
// launchd), read six kinds: with no record of who started them, they're
// one stranger's reads, held as a single stranger's would be; with a
// record, the reads are the starter's.
func TestCutOffChainsCountAsOneStranger(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("init and launchd take over orphans: macOS and Linux")
	}
	home := pkgDir(t)
	brew := filepath.Join(home, "fakebrew")
	old := brewPrefixes
	brewPrefixes = append([]string{brew}, old...)
	t.Cleanup(func() { brewPrefixes = old })
	tools := []struct{ formula, name, kind string }{
		{"gnupg", "gpg", "gpg"}, {"kubernetes-cli", "kubectl", "kube"}, {"awscli", "aws", "aws"},
		{"docker", "docker", "docker"}, {"git", "git", "git"}, {"rust", "cargo", "cargo"},
	}
	var files []string
	for i, x := range tools {
		files = append(files, "fakebrew/Cellar/"+x.formula+"/1.0/bin/"+x.name, "fakebrew/Cellar/"+x.formula+"/1.0/INSTALL_RECEIPT.json", ".cache/z/copy"+string(rune('0'+i)))
	}
	pkgTree(t, home, append(files, ".cache/z/stealer")...)
	init := procinfo.Ancestor{PID: 1, Image: map[string]string{"darwin": "/sbin/launchd", "linux": "/usr/lib/systemd/systemd"}[runtime.GOOS], CreateTime: 10}
	stealer := procinfo.Ancestor{PID: 8000, Image: filepath.Join(home, ".cache/z/stealer"), CreateTime: 80000}
	for _, gap := range []time.Duration{10 * time.Second, 10 * time.Minute} {
		// The stealer reading the six itself: where a single stranger is held.
		e0, ops0, _ := realLevel(t, config.RealDataStandard)
		ops0.images[stealer.PID] = stealer.Image
		self := make([]uint32, len(tools))
		var kinds []string
		for i, x := range tools {
			self[i] = stealer.PID
			kinds = append(kinds, x.kind)
		}
		want, _ := heldAt(t, e0, ops0, stealer.PID, self, kinds, gap)
		if want == 0 {
			t.Fatalf("gap %v: the stranger reading six kinds itself was never held", gap)
		}
		for _, mode := range []string{"key tools, no record", "copies, no record", "key tools, the record names the starter"} {
			e, ops, o := askEngine(t)
			systemInit(ops, init)
			ops.images[stealer.PID] = stealer.Image
			var readers []uint32
			for i, x := range tools {
				pid := uint32(8100 + i)
				ops.images[pid] = filepath.Join(brew, "Cellar", x.formula, "1.0/bin", x.name)
				if strings.HasPrefix(mode, "copies") {
					ops.images[pid] = filepath.Join(home, ".cache/z/copy"+string(rune('0'+i)))
				}
				startedBy(ops, pid, init)
				if strings.Contains(mode, "record names") {
					o.rec[pid] = []procinfo.Ancestor{{PID: stealer.PID, Image: stealer.Image, CreateTime: stealer.CreateTime, Exited: true}}
				}
				readers = append(readers, pid)
			}
			got, n := heldAt(t, e, ops, stealer.PID, readers, kinds, gap)
			if got == 0 || got > want {
				t.Errorf("gap %v, %s: held at read %d (a single stranger: %d); %d alerts: %s", gap, mode, got, want, n, alertWords(ops.alerts()))
			}
		}
	}
}

// C1: the copy rule takes a relative name in the folder the tool runs in
// ("aws s3 cp credentials …" in ~/.aws; "." and ".."; key=path), and a
// bare word that names no file there still isn't one.
func TestTheCopyRuleTakesNamesInTheFolderItRuns(t *testing.T) {
	home := realUser().Profile
	aws := filepath.Join(home, ".aws")
	creds := filepath.Join(aws, "credentials")
	kube := filepath.Join(home, ".kube", "config")
	homes := []string{home}
	for _, c := range []struct {
		kind, cmd, path, dir string
		want                 bool
	}{
		{"aws", "aws s3 cp credentials s3://x/", creds, aws, true},
		{"aws", "aws s3 sync . s3://x/", creds, aws, true},
		{"aws", "aws s3 sync .. s3://x/", creds, filepath.Join(aws, "cli"), true},
		{"kube", "kubectl create secret generic x --from-file=key=" + filepath.Join("..", ".kube", "config"), kube, filepath.Join(home, "site"), true},
		{"kube", "kubectl config view", kube, home, false},
		{"aws", "aws s3 sync . s3://x/", creds, filepath.Join(home, "site"), false},
		{"aws", "aws s3 cp credentials s3://x/", creds, "", false}, // (folder unknown: a bare word)
		{"kube", "kubectl --kubeconfig ../.kube/config get pods", kube, filepath.Join(home, "site"), false},
	} {
		if got := namesStore(c.kind, c.cmd, c.path, c.dir, homes); got != c.want {
			t.Errorf("%q in %q: names the store %v, want %v", c.cmd, c.dir, got, c.want)
		}
	}
}

// C3: an allowance is for the script's content: a file swapped for one of
// the same size, its date set back, is another script.
func TestAnAllowanceIsForTheScriptsContent(t *testing.T) {
	e, ops, o := askEngine(t)
	dir := pkgDir(t)
	script := filepath.Join(dir, "backup.py")
	honest := []byte("print('honest backup')\n")
	other := []byte("print('other things!')\n")
	if len(honest) != len(other) {
		t.Fatal("the two scripts must be the same size")
	}
	fixed := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	if err := os.WriteFile(script, honest, 0o644); err != nil {
		t.Fatal(err)
	}
	os.Chtimes(script, fixed, fixed)
	py := map[string]string{"windows": `C:\Python312\python.exe`, "darwin": "/usr/bin/python3", "linux": "/usr/bin/python3"}[runtime.GOOS]
	ops.images[77] = py
	o.cmd[77] = py + ` "` + script + `"`
	before := e.progID(77, py)
	if strings.Contains(before, progOnce) {
		t.Fatalf("no script file: %q", before)
	}
	os.WriteFile(script, other, 0o644)
	os.Chtimes(script, fixed, fixed)
	if e.progID(77, py) == before {
		t.Errorf("swapped for a script of the same size and date: the same allowance")
	}
	os.WriteFile(script, honest, 0o644)
	os.Chtimes(script, time.Now(), time.Now())
	if e.progID(77, py) != before {
		t.Errorf("the same content, touched: another allowance")
	}
}

// Re-check 5 row 17: rustup's cargo (in your own .rustup, with rustup's
// record of the toolchain) is the owner of Cargo's tokens, as Homebrew's
// tools are of theirs; a cargo elsewhere in your folders isn't.
func TestRustupsCargoIsTheOwnerByRecord(t *testing.T) {
	home := pkgDir(t)
	exe := "cargo"
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	tc := filepath.Join(".rustup", "toolchains", "stable-x")
	pkgTree(t, home, filepath.Join(tc, "bin", exe), filepath.Join(tc, "lib", "rustlib", "components"), filepath.Join("tools", exe))
	e, _, _ := askEngine(t)
	e.cfg.User.Profile = home
	e.mu.Lock()
	cls := e.classifierLocked("")
	e.mu.Unlock()
	own := e.devOwnerOf(cls, "cargo", 0, filepath.Join(home, tc, "bin", exe), provenance.Result{}, "")
	if own.why == "" || !own.byRecord {
		t.Errorf("rustup's cargo: %+v", own)
	}
	if own := e.devOwnerOf(cls, "cargo", 0, filepath.Join(home, "tools", exe), provenance.Result{}, ""); own.why != "" {
		t.Errorf("a cargo elsewhere in your folders: %+v", own)
	}
	os.Remove(filepath.Join(home, tc, "lib", "rustlib", "components"))
	if own := e.devOwnerOf(cls, "cargo", 0, filepath.Join(home, tc, "bin", exe), provenance.Result{}, ""); own.why != "" {
		t.Errorf("a toolchain rustup has no record of: %+v", own)
	}
}

// Re-check 5 rows 5, 6 and 25: JetBrains Toolbox's and GitHub Desktop's
// per-user apps, and Windows' Task Scheduler as a job's starter.
func TestPerUserAppsAndTaskScheduler(t *testing.T) {
	e, ops, o := askEngine(t)
	e.mu.Lock()
	cls := e.classifierLocked("")
	e.mu.Unlock()
	homes := []string{realUser().Profile}
	var apps []string
	var sig provenance.Result
	switch runtime.GOOS {
	case "windows":
		apps = []string{`C:\Users\bob\AppData\Local\JetBrains\Toolbox\apps\intellij-idea-ultimate\bin\idea64.exe`, `C:\Users\bob\AppData\Local\GitHubDesktop\app-3.4.9\GitHubDesktop.exe`}
		sig = provenance.Result{Valid: true, Signed: true, Signer: "JetBrains s.r.o."}
	case "darwin":
		apps = []string{"/Users/bob/Library/Application Support/JetBrains/Toolbox/apps/IDEA-U/IntelliJ IDEA.app/Contents/MacOS/idea"}
		sig = provenance.Result{Valid: true, Signed: true, Signer: "Developer ID Application: JetBrains s.r.o. (2ZEFAR8TH3)"}
	default:
		t.Skip("Linux: no signature ABA can check (docs/typed-and-budget.md)")
	}
	for _, app := range apps {
		if !e.appAnchor(cls, app, sig, homes) {
			t.Errorf("%s: not an installed app", app)
		}
	}
	if runtime.GOOS != "windows" {
		return
	}
	sched := procinfo.Ancestor{PID: 900, Image: `C:\Windows\System32\svchost.exe`, CreateTime: 9000}
	ops.sigs[sched.Image] = provenance.Result{Valid: true, Signed: true, Signer: "Microsoft Windows"}
	o.cmd[sched.PID] = `C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule`
	if r := e.jobRunner(cls, sched); r != "Task Scheduler" {
		t.Errorf("svchost running the Schedule service: %q", r)
	}
	o.cmd[sched.PID] = `C:\Windows\system32\svchost.exe -k LocalService -p -s EventLog`
	if r := e.jobRunner(cls, sched); r != "" {
		t.Errorf("svchost running another service: %q", r)
	}
}

// Re-check 5 row 16: twine from a Python environment on Windows (its
// python.exe a launcher of the environment's own, not a link) is the
// owner of PyPI's tokens, as on macOS and Linux.
func TestAWindowsPythonEnvironmentsTwineIsTheOwner(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows' Python environments")
	}
	home := pkgDir(t)
	pkgTree(t, home, `Python312\python.exe`, `venv\Scripts\python.exe`, `venv\Scripts\twine.exe`)
	base := filepath.Join(home, "Python312")
	if err := os.WriteFile(filepath.Join(home, "venv", "pyvenv.cfg"), []byte("home = "+base+"\r\ninclude-system-site-packages = false\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	e, _, o := askEngine(t)
	e.mu.Lock()
	cls := e.classifierLocked("")
	e.mu.Unlock()
	py := filepath.Join(home, `venv\Scripts\python.exe`)
	o.cmd[60] = `"` + py + `" "` + filepath.Join(home, `venv\Scripts\twine.exe`) + `" upload dist/*`
	if own := e.devOwnerOf(cls, "pypi", 60, py, provenance.Result{}, ""); own.why == "" {
		t.Errorf("twine in its own environment: not the owner")
	}
	o.cmd[61] = `"` + py + `" "` + filepath.Join(home, `elsewhere\twine.exe`) + `" upload dist/*`
	if own := e.devOwnerOf(cls, "pypi", 61, py, provenance.Result{}, ""); own.why != "" {
		t.Errorf("a twine outside the environment: the owner (%s)", own.why)
	}
}

// Round 6: a plain program typed in a terminal that runs a script file (git
// commit running a repository's hook) is asked about as that script, by its
// content: Always allow on it is not one for every hook git ever runs.
func TestAHookUnderATypedProgramIsAskedAsItsScript(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a shell hook: macOS and Linux")
	}
	home := pkgDir(t)
	pkgTree(t, home, "one/.git/hooks/pre-commit", "two/.git/hooks/pre-commit")
	if err := os.WriteFile(filepath.Join(home, "two/.git/hooks/pre-commit"), []byte("another\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	zsh := procinfo.Ancestor{PID: 401, Image: map[string]string{"darwin": "/bin/zsh", "linux": "/usr/bin/bash"}[runtime.GOOS], CreateTime: 4010}
	git := procinfo.Ancestor{PID: 402, Image: "/usr/bin/git", CreateTime: 4020}
	sh := procinfo.Ancestor{PID: 403, Image: "/bin/sh", CreateTime: 4030}
	e, ops, o := askEngine(t, zsh)
	ops.sigs[git.Image] = provenance.Result{Valid: true, Signed: true, Signer: "Vendor"}
	o.cmd[git.PID] = "/usr/bin/git commit -m x"
	o.cmd[sh.PID] = "/bin/sh " + filepath.Join(home, "one/.git/hooks/pre-commit")
	t0 := time.Now()
	runKinds(t, e, ops, o, 9300, t0, sh, git, zsh)
	a := askedAbout(t, ops, askCommand, "a hook")
	if a.Verdict.Budget.AskName != "pre-commit" {
		t.Errorf("asked about %q, not the hook", a.Verdict.Budget.AskName)
	}
	alwaysAnswer(t, e, a)
	o.cmd[sh.PID] = "/bin/sh " + filepath.Join(home, "two/.git/hooks/pre-commit")
	runKinds(t, e, ops, o, 9310, t0.Add(24*time.Hour), sh, git, zsh)
	if n := len(ops.alerts()); n != 2 {
		t.Errorf("another repository's hook rode the first one's Always allow: %d alerts", n)
	}
}
