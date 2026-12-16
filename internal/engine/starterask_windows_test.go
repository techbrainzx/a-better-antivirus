package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Windows run 2026-12-15, line 3: deploy.bat typed in cmd runs inside the
// window, so the key tools it starts are the window's own children, as
// tools typed by hand are. They are counted under what was typed in that
// window: quiet below the limit, one question at the third kind, held, and
// let go once (no file to allow for good: as bash -c on the other
// systems). Another window is asked again.
func TestKeyToolsStartedStraightFromATypedWindowAreAskedOnce(t *testing.T) {
	explorer := procinfo.Ancestor{PID: 400, Image: `C:\Windows\explorer.exe`, CreateTime: 4000}
	cmd := procinfo.Ancestor{PID: 401, Image: `C:\Windows\System32\cmd.exe`, CreateTime: 4010}
	cmd2 := procinfo.Ancestor{PID: 402, Image: cmd.Image, CreateTime: 4020}
	e, ops, o := askEngine(t, cmd, cmd2)
	o.cmd[cmd.PID] = `"C:\Windows\System32\cmd.exe" `
	t0 := time.Now()
	pids := runKinds(t, e, ops, o, 9300, t0, cmd, explorer)
	all := ops.alerts()
	if len(all) != 1 {
		t.Fatalf("three kinds from a typed window: %d alerts (want its one question): %s", len(all), alertWords(all))
	}
	a := all[0]
	m := a.Verdict.Budget
	if m == nil || m.Ask != askCommand {
		t.Fatalf("not its question: %q %+v", a.Title, m)
	}
	if m.AlwaysOffered() || !strings.Contains(m.Prog, progOnce) {
		t.Errorf("Always allow offered for what was typed in a window: %+v", m)
	}
	if strings.Contains(strings.ToLower(a.Title), "stealer") {
		t.Errorf("told as a stealer: %q", a.Title)
	}
	if !ops.frozen(pids[2]) {
		t.Errorf("the third kind isn't held at its question")
	}
	// Another window, the next day: asked again (nothing lasting).
	o.cmd[cmd2.PID] = o.cmd[cmd.PID]
	runKinds(t, e, ops, o, 9310, t0.Add(24*time.Hour), cmd2, explorer)
	if n := len(ops.alerts()); n != 2 {
		t.Errorf("another window: %d alerts (want asked again): %s\n%s", n, alertWords(ops.alerts()), strings.Join(ops.logs, "\n"))
	}
}

// sessionZeroOps: every process runs in Windows' session 0 (a scheduled
// task run whether the person is signed in or not).
type sessionZeroOps struct{ *askOps }

func (sessionZeroOps) UserSession(uint32) bool { return false }

// Windows run 2026-12-15, line 4: a scheduled job of the person's, run by
// Task Scheduler in session 0, had its question decided ("its question" in
// the log) and then never shown. It reaches the person, as on the other
// systems: told, plainly, as the job's question; never told as a stealer.
func TestATaskSchedulerJobsQuestionReachesThePerson(t *testing.T) {
	e, ops, o := askEngine(t)
	e.Ops = sessionZeroOps{o}
	sched := procinfo.Ancestor{PID: 900, Image: `C:\Windows\System32\svchost.exe`, CreateTime: 9000}
	ops.sigs[sched.Image] = provenance.Result{Valid: true, Signed: true, Signer: "Microsoft Windows"}
	o.cmd[sched.PID] = `C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule`
	job := procinfo.Ancestor{PID: 7701, Image: `C:\Windows\System32\cmd.exe`, CreateTime: 77010}
	o.cmd[job.PID] = `C:\Windows\system32\cmd.exe /c C:\Users\bob\proj\deploy.bat`
	runKinds(t, e, ops, o, 9300, time.Now(), job, sched)
	all := ops.alerts()
	if len(all) == 0 {
		t.Fatalf("the job's question: nothing reached the person: %q", ops.logs)
	}
	for _, a := range all {
		if m := a.Verdict.Budget; m == nil || m.Ask != askJob {
			t.Errorf("not the job's question: %q %+v", a.Title, m)
		}
		if strings.Contains(strings.ToLower(a.Title), "stealer") {
			t.Errorf("told as a stealer: %q", a.Title)
		}
	}
}

// sshOnce has the system's ssh, started by chain, read the SSH keys once
// at at (pid: its fake pid).
func sshOnce(t *testing.T, e *Engine, ops *realOps, o *askOps, pid uint32, at time.Time, chain ...procinfo.Ancestor) {
	t.Helper()
	img := sysTool(ops, "ssh")
	ops.images[pid] = img
	o.cmd[pid] = img + " x"
	startedBy(ops, pid, chain...)
	e.HandleRealRead(devRead(devStores(t)["ssh"], pid, img, at))
}

// Re-check 4h (beta.51), line 23: the job's question was decided ("its
// question") and dropped as "told already", because ssh-keygen had been
// told about reading the SSH keys 23 minutes before, for something else.
// A question of something the person set up is asked by its own rule, not
// by what was told about the tool before.
func TestAJobsQuestionIsNotLostToAnEarlierAlertAboutItsTool(t *testing.T) {
	e, ops, o := askEngine(t)
	e.Ops = sessionZeroOps{o}
	sched := procinfo.Ancestor{PID: 900, Image: `C:\Windows\System32\svchost.exe`, CreateTime: 9000}
	ops.sigs[sched.Image] = provenance.Result{Valid: true, Signed: true, Signer: "Microsoft Windows"}
	o.cmd[sched.PID] = `C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule`
	t0 := time.Now()
	first := procinfo.Ancestor{PID: 7701, Image: `C:\Windows\System32\cmd.exe`, CreateTime: 77010}
	o.cmd[first.PID] = `C:\Windows\system32\cmd.exe /c C:\Users\bob\proj\backup.bat`
	sshOnce(t, e, ops, o, 9300, t0, first, sched)
	if n := len(ops.alerts()); n != 1 {
		t.Fatalf("the first job: %d alerts (want its question): %s", n, alertWords(ops.alerts()))
	}
	second := procinfo.Ancestor{PID: 7801, Image: first.Image, CreateTime: 78010}
	o.cmd[second.PID] = `C:\Windows\system32\cmd.exe /c C:\Users\bob\proj\deploy.bat`
	sshOnce(t, e, ops, o, 9310, t0.Add(20*time.Minute), second, sched)
	all := ops.alerts()
	if len(all) != 2 {
		t.Fatalf("another job, the same tool and keys: %d alerts (want its own question): %s\n%s", len(all), alertWords(all), strings.Join(ops.logs, "\n"))
	}
	if m := all[1].Verdict.Budget; m == nil || m.Ask != askJob || !strings.Contains(strings.Join(all[1].Verdict.Reasons, " "), "This is my scheduled job: always allow") {
		t.Errorf("not the job's question: %q %+v", all[1].Title, m)
	}
	// The same job again: told once, not again.
	sshOnce(t, e, ops, o, 9320, t0.Add(30*time.Minute), second, sched)
	if n := len(ops.alerts()); n != 2 {
		t.Errorf("the same job again: %d alerts (want told once)", n)
	}
}

// Re-check 4h, line 23: Explorer once started by a scheduled task (then
// restarted from Task Manager) made what the person started from their
// desktop "your scheduled job explorer.exe". The desktop is never a job's
// entry, whoever started it.
func TestTheDesktopIsNeverAScheduledJob(t *testing.T) {
	e, ops, o := askEngine(t)
	sched := procinfo.Ancestor{PID: 900, Image: `C:\Windows\System32\svchost.exe`, CreateTime: 9000}
	ops.sigs[sched.Image] = provenance.Result{Valid: true, Signed: true, Signer: "Microsoft Windows"}
	o.cmd[sched.PID] = `C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule`
	oldExplorer := procinfo.Ancestor{PID: 600, Image: `C:\Windows\explorer.exe`, CreateTime: 6000}
	ops.sigs[oldExplorer.Image] = provenance.Result{Valid: true, Signed: true, Signer: "Microsoft Windows"}
	taskmgr := procinfo.Ancestor{PID: 610, Image: `C:\Windows\System32\Taskmgr.exe`, CreateTime: 6100}
	ops.sigs[taskmgr.Image] = provenance.Result{Valid: true, Signed: true, Signer: "Microsoft Windows"}
	cmd := procinfo.Ancestor{PID: 620, Image: `C:\Windows\System32\cmd.exe`, CreateTime: 6200}
	o.cmd[cmd.PID] = `C:\Windows\system32\cmd.exe /c C:\Users\bob\proj\deploy.bat`
	runKinds(t, e, ops, o, 9300, time.Now(), cmd, taskmgr, oldExplorer, sched)
	for _, a := range ops.alerts() {
		if m := a.Verdict.Budget; m != nil && m.Ask == askJob {
			t.Errorf("what was started from the desktop is a scheduled job: %q", a.Title)
		}
	}
}
