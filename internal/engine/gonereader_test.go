package engine

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/trust"
)

// quitOps is realOps where some processes have exited (no start time, no
// file: their number nobody's or someone else's), and Verify can be made
// to fail the hard way (a panic in the judge). Log lines are kept.
type quitOps struct {
	*realOps
	gone        map[uint32]bool
	starts      map[uint32]procinfo.Ancestor // the record of process starts
	cmds        map[uint32]string
	created     map[uint32]int64 // start times, where not realOps' made-up ones
	parents     map[uint32][]procinfo.Ancestor
	anyParent   []procinfo.Ancestor // what started a process parents doesn't name (nil: nothing seen)
	hashes      map[string]string
	panicVerify bool
	// panicForensics: a mistake in the step right after the freeze.
	panicForensics bool
	logMu          sync.Mutex
	logs           []string
}

func (g *quitOps) CreateTime(pid uint32) int64 {
	if g.gone[pid] {
		return 0
	}
	if ct, ok := g.created[pid]; ok {
		return ct
	}
	return g.realOps.CreateTime(pid)
}
func (g *quitOps) StartOf(pid uint32, _ time.Time) (int64, string) {
	a := g.starts[pid]
	return a.CreateTime, a.Image
}
func (g *quitOps) CommandLine(pid uint32) string {
	if g.gone[pid] {
		return ""
	}
	return g.cmds[pid]
}
func (g *quitOps) Ancestors(pid uint32) []procinfo.Ancestor {
	if g.gone[pid] {
		return nil
	}
	if p, ok := g.parents[pid]; ok {
		return p
	}
	return g.anyParent
}
func (g *quitOps) Hash(p string) string { return g.hashes[p] }
func (g *quitOps) ImagePath(pid uint32) (string, error) {
	if g.gone[pid] {
		return "", os.ErrNotExist
	}
	return g.realOps.ImagePath(pid)
}
func (g *quitOps) Verify(p string) provenance.Result {
	if g.panicVerify {
		var m map[string]int
		m["boom"]++ // (a nil map: a real mistake, not a panic() call)
	}
	return g.realOps.Verify(p)
}
func (g *quitOps) Forensics(pid uint32, p *alerts.Process) {
	if g.panicForensics {
		var m map[string]int
		m["boom"]++
	}
	g.realOps.Forensics(pid, p)
}
func (g *quitOps) VerifyWithin(p string, _ time.Duration) provenance.Result { return g.Verify(p) }
func (g *quitOps) Logf(format string, a ...any) {
	g.logMu.Lock()
	defer g.logMu.Unlock()
	if len(a) > 0 {
		if s, ok := a[0].(string); ok && format == "%s" {
			g.logs = append(g.logs, s)
			return
		}
	}
	g.logs = append(g.logs, format)
}
func (g *quitOps) panics() []string {
	g.logMu.Lock()
	defer g.logMu.Unlock()
	var out []string
	for _, l := range g.logs {
		if strings.Contains(l, "PANIC") {
			out = append(out, l)
		}
	}
	return out
}

// quitEngine: Balanced, one bait in Documents, and an unsigned program
// of the person's own (a temporary folder: their folders, on every system).
func quitEngine(t *testing.T) (*Engine, *quitOps, string, string) {
	t.Helper()
	o := &quitOps{realOps: newRealOps(), gone: map[uint32]bool{}}
	e := New(o, 1)
	cfg := config.Default()
	cfg.User = realUser()
	cfg.RealDataGuard = false
	cfg.InstantFreeze = false
	bait := filepath.Join(realUser().Documents, "passwords.txt")
	st := config.NewState()
	st.Baits["documents-passwords"] = &config.BaitState{ID: "documents-passwords", Name: "password list in Documents", Files: []config.BaitFile{{Path: bait, Audit: true}}}
	e.Configure(cfg, st)
	own := filepath.Join(t.TempDir(), "updater7")
	if runtime.GOOS == "windows" {
		own += ".exe"
	}
	if err := os.WriteFile(own, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	return e, o, own, bait
}

// 32c2d866 crashed on Linux: a program of the person's own that read a bait
// and quit before ABA judged it, with no starter (the catch is about it, not
// about what started it). The catch was lost. Every combination of a quit
// reader the swap code can meet: no starter, no start time, no file, a
// system tool; none may crash, and the person's own program is caught.
func TestGoneReadersNeverCrash(t *testing.T) {
	tool := "/bin/cat"
	switch runtime.GOOS {
	case "linux":
		tool = "/usr/bin/cat"
	case "windows":
		tool = `C:\Windows\System32\findstr.exe`
	}
	const pid = 4000000001 // (a number no system gives: nothing real is looked at)
	cases := []struct {
		name    string
		image   func(own string) string
		created int64
		exited  bool
		caught  bool // the alert is about the reader, which had exited
	}{
		{"own program, quit, start time known", func(o string) string { return o }, 7, false, true},
		{"own program, quit, flagged exited", func(o string) string { return o }, 7, true, true},
		{"own program, quit, no start time", func(o string) string { return o }, 0, true, true},
		{"system tool, quit, no starter", func(string) string { return tool }, 7, true, false},
		{"no file known, quit", func(string) string { return "" }, 0, true, false},
		{"no file known, start time known", func(string) string { return "" }, 7, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, o, own, bait := quitEngine(t)
			o.gone[pid] = true
			img := c.image(own)
			e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: bait, PID: pid, Image: img, Created: c.created, Exited: c.exited})
			if p := o.panics(); len(p) > 0 {
				t.Fatalf("crashed: %s", p[0])
			}
			if !c.caught {
				return
			}
			as := o.alerts()
			if len(as) != 1 {
				t.Fatalf("%d alerts: %s", len(as), alertWords(as))
			}
			a := as[0]
			if a.Process == nil || a.Process.Image != img || !a.Process.Exited || a.Process.PID != pid {
				t.Fatalf("the alert's program: %+v", a.Process)
			}
			if hasPID(o.suspended, pid) {
				t.Fatal("a number that may be someone else's was frozen")
			}
		})
	}
}

// The starters the swap code may be handed: none, one with no file, one
// with a name but no folder, one the record knows no start time of. Only
// a full path of the person's own counts, and no start time is never a
// crash (the report says it can't tell).
func TestShownStarterOddRecords(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows: TestExitedStarterIsTheCatch, through the whole engine")
	}
	_, _, own, _ := quitEngine(t)
	cls := &classify.Classifier{Env: classify.DefaultEnv()}
	e := &Engine{Ops: starterOps{running: map[uint32]bool{}}}
	oa := &detect.Access{PID: 4000000001, Image: "/bin/cat"}
	for _, c := range []struct {
		name string
		s    *procinfo.Ancestor
		want bool
	}{
		{"no starter", nil, false},
		{"a starter with no file", &procinfo.Ancestor{PID: 30}, false},
		{"a name but no folder", &procinfo.Ancestor{PID: 30, Image: "updater7"}, false},
		{"no start time on record", &procinfo.Ancestor{PID: 30, Image: own}, true},
	} {
		v := classify.Verdict{Tier: config.TierCritical, ExitedStarter: c.s, Reasons: []string{"x"}}
		s, sig := e.shownStarter(cls, v, oa, "/bin/cat", true, false, nil)
		if (s != nil) != c.want {
			t.Fatalf("%s: %+v", c.name, s)
		}
		if s == nil {
			continue
		}
		p := starterProcess(s, sig, "/bin/cat", "")
		if p.Image != own || !procinfo.CreateTimeAt(s.CreateTime).IsZero() {
			t.Fatalf("%s: %+v", c.name, p)
		}
		if r := starterReasons(v.Reasons, s, sig, "/bin/cat"); len(r) != 2 {
			t.Fatalf("%s: reasons %q", c.name, r)
		}
	}
}

// A mistake in judging a read never loses the catch: the panic is in the
// service log with its stack, and a fallback alert built from the plain
// facts of the read (the bait, the program, its process number) is saved
// and told like any other. Every system.
func TestPanicInTheJudgeStillAlerts(t *testing.T) {
	e, o, own, bait := quitEngine(t)
	const pid = 4000000002
	o.images[pid] = own
	o.panicVerify = true
	e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: bait, PID: pid, Image: own})
	p := o.panics()
	if len(p) == 0 || !strings.Contains(p[0], "goroutine") {
		t.Fatalf("no panic with its stack in the log: %q", o.logs)
	}
	as := o.alerts()
	if len(as) != 1 {
		t.Fatalf("%d alerts: %s", len(as), alertWords(as))
	}
	a := as[0]
	if a.Process == nil || a.Process.PID != pid || a.Process.Image != own || len(a.Baits) != 1 || a.Baits[0].Path != bait ||
		len(a.Verdict.Reasons) == 0 || !strings.Contains(a.Verdict.Reasons[0], "error") || a.Tier == "" {
		t.Fatalf("fallback alert: %+v %+v", a, a.Process)
	}
	if len(o.told) != 1 {
		t.Fatalf("told %v", o.told)
	}
}

// Windows' event log names a reader by its number only, seconds late. When
// the reader has quit and its number is a new process's by then, the record
// of process starts says who had the number at the read: the reader is
// judged (gone), and the new holder is never frozen or named.
func TestLateEventNumberReused(t *testing.T) {
	e, o, own, bait := quitEngine(t)
	const pid = 4000000003
	innocent := "/bin/sleep"
	if runtime.GOOS == "windows" {
		innocent = `C:\Windows\System32\timeout.exe`
	}
	o.images[pid] = innocent
	// (Real start times, in this system's own unit: this test's own, and
	// one 30 s before it.)
	now, err := procinfo.CreateTime(uint32(os.Getpid()))
	if err != nil || procinfo.CreateTimeAt(now).IsZero() {
		t.Fatalf("this test's own start time: %d %v", now, err)
	}
	o.created = map[uint32]int64{pid: now}
	o.starts = map[uint32]procinfo.Ancestor{pid: {PID: pid, CreateTime: before(now, 30*time.Second), Image: own}}
	e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: bait, PID: pid, Image: own})
	as := o.alerts()
	if len(as) != 1 || as[0].Process == nil || as[0].Process.Image != own || !as[0].Process.Exited {
		t.Fatalf("alerts: %s", alertWords(as))
	}
	if o.frozen(pid) {
		t.Fatalf("the number's new holder was frozen: %v", o.suspended)
	}
	if strings.Contains(alertWords(as), "sleep") || strings.Contains(alertWords(as), "timeout") {
		t.Fatalf("the new holder is named: %s", alertWords(as))
	}
	// The record's start is the running one's, to the unit: the reader,
	// still running, judged live as before.
	e2, o2, own2, bait2 := quitEngine(t)
	o2.images[pid] = own2
	o2.created = map[uint32]int64{pid: now}
	o2.starts = map[uint32]procinfo.Ancestor{pid: {PID: pid, CreateTime: now, Image: own2}}
	e2.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: bait2, PID: pid, Image: own2})
	if as := o2.alerts(); len(as) != 1 || as[0].Process.Exited {
		t.Fatalf("live reader: %s", alertWords(as))
	}
}

// before is the start time ct (procinfo.CreateTime's unit on this system)
// moved d earlier.
func before(ct int64, d time.Duration) int64 {
	unit := procinfo.CreateTimeAt(ct).Sub(procinfo.CreateTimeAt(ct - 1))
	return ct - int64(d/unit)
}

// R5: a backup script's copy tool that had finished by the time its reads
// were judged (the alert path, on every system) read four baits: one
// alert, not four. Trusted from that alert ("It's mine": the tool, its
// exact command as seen while it ran, the script that started it, the
// folder it copies), the next run is quiet; the script changed, it isn't.
func TestQuitBackupOneAlertThenQuiet(t *testing.T) {
	_, o, own, _ := quitEngine(t)
	tool, docs := "/usr/bin/rsync", realUser().Documents
	if runtime.GOOS == "windows" {
		tool = `C:\Windows\System32\Robocopy.exe`
	}
	o.sigs[tool] = provenance.Result{Signed: true, Valid: true, Signer: "Software Signing"}
	o.hashes = map[string]string{own: "aaa"}
	o.cmds = map[uint32]string{}
	o.parents = map[uint32][]procinfo.Ancestor{}
	e := New(o, 1)
	cfg := config.Default()
	cfg.User, cfg.RealDataGuard, cfg.InstantFreeze = realUser(), false, false
	st := config.NewState()
	var baits []string
	for _, id := range []string{"documents-passwords", "keepass", "seed-phrase", "backup-codes"} {
		b := filepath.Join(docs, id+".txt")
		baits = append(baits, b)
		st.Baits[id] = &config.BaitState{ID: id, Name: id, Files: []config.BaitFile{{Path: b, Audit: true}}}
	}
	e.Configure(cfg, st)
	extra := ""
	run := func(pid uint32) {
		// It runs (seen opening a bait: noted), then has finished when
		// each of its reads is judged.
		o.gone[pid] = false
		o.images[pid] = tool
		o.cmds[pid] = tool + " -a" + extra + " " + docs + " /tmp/backup"
		o.parents[pid] = []procinfo.Ancestor{{PID: 77, Image: own, CreateTime: 770}}
		o.images[77] = own
		o.cmds[77] = "/bin/sh backup.sh --nightly"
		e.NoteReader(pid)
		o.gone[pid] = true
		delete(o.images, pid)
		for _, b := range baits {
			e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: b, PID: pid, Image: tool, Created: int64(pid) * 10, Exited: true})
		}
	}
	run(5001)
	as := o.alerts()
	if len(as) != 1 {
		t.Fatalf("one run, %d alerts: %s", len(as), alertWords(as))
	}
	a := as[0]
	if len(a.Baits) != len(baits) {
		t.Fatalf("%d baits on the alert", len(a.Baits))
	}
	if runtime.GOOS == "linux" {
		return // (Linux checks the chain from /proc: TestTrustedBackupScriptLinux)
	}
	if a.Process.CommandLine == "" || a.Process.Starter != own || a.Process.StarterSHA256 != "aaa" || a.Process.StarterCommandLine != o.cmds[77] {
		t.Fatalf("what It's mine needs: %+v", a.Process)
	}
	rule, why := trust.Rule(a)
	if why != "" || rule.Starter != own || len(rule.Folders) == 0 || rule.StarterCommand != o.cmds[77] {
		t.Fatalf("rule %+v, %q", rule, why)
	}
	cfg.Ignore = append(cfg.Ignore, rule)
	e.Configure(cfg, st)
	run(5002)
	if as := o.alerts(); len(as) != 1 {
		t.Fatalf("the trusted backup's next run: %s", alertWords(as[1:]))
	}
	o.hashes[own] = "bbb" // the script was edited
	run(5003)
	as = o.alerts()
	var changed *alerts.Alert
	for _, x := range as {
		if x.Process != nil && x.Process.PID == 5003 {
			changed = x
		}
	}
	if len(as) != 2 || changed == nil || len(changed.Baits) != len(baits) || !strings.Contains(strings.Join(changed.Verdict.Reasons, " "), "changed since") {
		t.Fatalf("changed script: %s", alertWords(as))
	}
	if d := changed.Verdict.NotBackup; d == nil || d.Kind != "script" || d.What != filepath.Base(own) {
		t.Fatalf("changed script, for the app and the notification: %+v", d)
	}
	// The script as it was, the command with a new option (test step 6:
	// /MIR): one alert, saying so.
	o.hashes[own], extra = "aaa", " --delete"
	run(5004)
	as = o.alerts()
	var opt *alerts.Alert
	for _, x := range as {
		if x.Process != nil && x.Process.PID == 5004 {
			opt = x
		}
	}
	if len(as) != 3 || opt == nil {
		t.Fatalf("a new option: %s", alertWords(as))
	}
	if d := opt.Verdict.NotBackup; d == nil || d.Kind != "option" || d.What != "--delete" ||
		!strings.Contains(strings.Join(opt.Verdict.Reasons, " "), "the command has a new option (--delete)") {
		t.Fatalf("a new option: %+v %v", d, opt.Verdict.Reasons)
	}
}

// R5 step 4 (beta.19): the script was edited, then robocopy and the
// script's PowerShell had both finished before ABA judged the reads. The
// reason named the script (from what ABA saw while the copy ran), but the
// headline named Robocopy.exe: the script, found while it ran, is the
// alert's program too (headline, card, History, Not mine), as when ABA
// finds it at the alert.
func TestChangedScriptBothQuitNamesTheScript(t *testing.T) {
	_, o, _, _ := quitEngine(t)
	tool, docs := "/usr/bin/rsync", realUser().Documents
	script := filepath.Join(t.TempDir(), "backup.sh")
	host := "/bin/sh"
	if runtime.GOOS == "windows" {
		tool, script, host = `C:\Windows\System32\Robocopy.exe`, filepath.Join(filepath.Dir(script), "backup.ps1"), `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	}
	o.sigs[tool] = provenance.Result{Signed: true, Valid: true, Signer: "Software Signing"}
	o.hashes = map[string]string{script: "bbb"} // (edited since It's mine: "aaa" then)
	o.cmds = map[uint32]string{}
	e := New(o, 1)
	cfg := config.Default()
	cfg.User, cfg.RealDataGuard, cfg.InstantFreeze = realUser(), false, false
	cmd := tool + " -a " + docs + " /tmp/backup"
	way := host + " " + script
	cfg.Ignore = []config.IgnoreRule{{Path: tool, CommandLine: cmd, Starter: script, StarterSHA256: "aaa", StarterCommand: way,
		Folders: []string{docs}, Baits: []string{"documents-passwords"}}}
	st := config.NewState()
	bait := filepath.Join(docs, "documents-passwords.txt")
	st.Baits["documents-passwords"] = &config.BaitState{ID: "documents-passwords", Name: "passwords", Files: []config.BaitFile{{Path: bait, Audit: true}}}
	e.Configure(cfg, st)
	const pid = 6001
	ct := int64(pid) * 10
	// Seen while it ran: the script behind it (toolScript then); by the
	// alert, nothing of it or its script is left to find.
	e.seenR.m = map[uint32]seenReader{pid: {ct: ct, image: tool, cmd: cmd, starter: script, starterCmd: way, at: time.Now(),
		script: &alerts.Hosted{Kind: "script", Path: script, By: host, ByCmd: way}}}
	o.gone[pid] = true
	e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: bait, PID: pid, Image: tool, Created: ct, Exited: true})
	as := o.alerts()
	if len(as) != 1 {
		t.Fatalf("%d alerts: %s", len(as), alertWords(as))
	}
	a := as[0]
	name := filepath.Base(script)
	if a.ShownName() != name || !strings.Contains(a.Title, name) || a.Process.Hosted == nil || a.Process.Hosted.Path != script {
		t.Fatalf("not named by its script: %q, %q, %+v", a.ShownName(), a.Title, a.Process.Hosted)
	}
	if runtime.GOOS != "linux" && (!strings.Contains(strings.Join(a.Verdict.Reasons, " "), name+" has changed since") ||
		a.Verdict.NotBackup == nil || a.Verdict.NotBackup.Kind != "script" || a.Verdict.NotBackup.What != name) {
		t.Fatalf("reason: %v %+v", a.Verdict.Reasons, a.Verdict.NotBackup)
	}
}

// A mistake after the freeze (here in the forensics, the step right after
// it) keeps what was frozen: the fallback alert says so and lists the
// freeze, and the frozen process is on record under that alert (as any
// alert's is), so It's mine lets it go and Kill it ends it. Nothing is let
// go by itself.
func TestPanicAfterTheFreezeKeepsItFrozen(t *testing.T) {
	e, o, own, bait := quitEngine(t)
	const pid = 4000000004
	o.images[pid] = own
	o.panicForensics = true
	e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: bait, PID: pid, Image: own})
	if len(o.panics()) == 0 {
		t.Fatal("no panic: the test didn't reach the step after the freeze")
	}
	if !o.frozen(pid) {
		t.Fatalf("not frozen before the error: %v", o.suspended)
	}
	as := o.alerts()
	if len(as) != 1 {
		t.Fatalf("%d alerts: %s", len(as), alertWords(as))
	}
	a := as[0]
	if a.Tier != config.TierCritical || !a.Did(config.ActionFreeze) || !strings.Contains(a.Summary, "frozen 1 process") ||
		!strings.Contains(a.Summary, "It's mine lets it go") || a.Process == nil || a.Process.Image != own {
		t.Fatalf("fallback alert: tier %s, actions %+v, summary %q", a.Tier, a.Actions, a.Summary)
	}
	var rec []config.FrozenProcess
	o.UpdateState(func(st *config.State) error { rec = append(rec, st.Frozen...); return nil })
	if len(rec) != 1 || rec[0].PID != pid || rec[0].AlertID != a.ID || rec[0].CreateTime == 0 {
		t.Fatalf("on record: %+v (alert %s)", rec, a.ID)
	}
	o.mu.Lock()
	resumed := append([]uint32(nil), o.resumed...)
	o.mu.Unlock()
	if hasPID(resumed, pid) {
		t.Fatal("let go by itself after the error")
	}
}
