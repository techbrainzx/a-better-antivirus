// Package respond undoes or finishes responses: release isolation, resume or
// kill frozen processes, unblock programs. Used by the elevated CLI.
package respond

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/netguard"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/remotelive"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
	"github.com/vulnix0x4/a-better-antivirus/internal/trust"
)

// Report lists what was done.
type Report struct {
	Lines  []string
	Errors []string
}

func (r *Report) ok(f string, a ...any)  { r.Lines = append(r.Lines, fmt.Sprintf(f, a...)) }
func (r *Report) bad(f string, a ...any) { r.Errors = append(r.Errors, fmt.Sprintf(f, a...)) }

// Release restores the network and resumes/unblocks everything (alertID ""),
// or only what belongs to one alert.
func Release(alertID string) (*Report, error) {
	rep := &Report{}
	// Release lets frozen programs go: refused while someone is connected,
	// for an alert about a remote session, before anything is let go
	// (round 7; Release all: if any of what it would let go is one).
	if err := LetRunGate(releasingFor(alertID)...); err != nil {
		return rep, err
	}
	return release(alertID, rep)
}

// ReleaseForUninstall is Release("") for uninstalling ABA, which leaves
// nothing frozen or cut off behind, whoever is connected.
func ReleaseForUninstall() (*Report, error) { return release("", &Report{}) }

// releasingFor is releasing (a variable for tests).
var releasingFor = releasing

// releasing: the alerts Release(alertID) would let go of (all of them for
// "": every alert something is frozen, cut off or isolated for).
func releasing(alertID string) []*alerts.Alert {
	var out []*alerts.Alert
	if alertID != "" {
		if a, err := alerts.LoadExact(alertID); err == nil {
			out = append(out, a)
		}
		return out
	}
	st, err := config.LoadState()
	if err != nil || st == nil {
		return nil
	}
	seen := map[string]bool{}
	add := func(id string) {
		if id == "" || seen[id] {
			return
		}
		seen[id] = true
		if a, err := alerts.LoadExact(id); err == nil {
			out = append(out, a)
		}
	}
	for _, f := range st.Frozen {
		add(f.AlertID)
	}
	for _, b := range st.Blocked {
		add(b.AlertID)
	}
	if st.Isolation != nil {
		add(st.Isolation.AlertID)
	}
	return out
}

func release(alertID string, rep *Report) (*Report, error) {

	// 1. Network first, without the state lock. Getting the user back online
	// must never depend on the service being responsive: if it's busy or
	// stuck holding the lock, isolation would otherwise stay in place.
	snap, readErr := config.LoadState() // lock-free read (writes are atomic renames)
	ours := alertID == "" || (snap != nil && snap.Isolation != nil && snap.Isolation.AlertID == alertID)
	if readErr != nil {
		rep.bad("couldn't read the network record: %v", readErr)
	}
	if ours {
		if err := netguard.Unisolate(); err != nil {
			rep.bad("remove isolation: %v", err)
		}
		if snap != nil && len(snap.DisabledAdapters) > 0 {
			if err := netguard.EnableAdapters(snap.DisabledAdapters); err != nil {
				rep.bad("re-enable adapters: %v", err)
			} else {
				rep.ok("re-enabled adapters: %s", strings.Join(snap.DisabledAdapters, ", "))
			}
		}
	}

	networkOK := ours && len(rep.Errors) == 0

	// 2. Unfreeze and unblock, and record it all, under the lock.
	attempted := false
	err := config.UpdateState(func(st *config.State) error {
		attempted = true
		if networkOK {
			recordNetworkRelease(st, snap, rep)
		}
		st.Frozen = resumeWhere(st.Frozen, alertID, rep)
		st.Blocked = unblockWhere(st.Blocked, alertID, rep)
		return nil
	})
	if err != nil {
		// Still undo what we can without the bookkeeping.
		if !attempted && snap != nil {
			resumeWhere(snap.Frozen, alertID, rep)
			unblockWhere(snap.Blocked, alertID, rep)
		}
		return rep, fmt.Errorf("couldn't update ABA's records: %w", err)
	}
	released()
	return rep, rep.finish(alertID, "released", markResolved)
}

// Don't erase a new isolation that started while restoring the network.
func recordNetworkRelease(st, snap *config.State, rep *Report) {
	if snap == nil || (st.Isolation == nil) != (snap.Isolation == nil) ||
		(st.Isolation != nil && *st.Isolation != *snap.Isolation) ||
		!slices.Equal(st.DisabledAdapters, snap.DisabledAdapters) {
		rep.bad("network isolation changed during release. Check the current status and retry")
		return
	}
	st.Isolation, st.DisabledAdapters = nil, nil
	rep.ok("network isolation removed")
}

// A partial response keeps the decision open for another attempt.
func (r *Report) finish(id, note string, resolve func(string, string) error) error {
	if len(r.Errors) != 0 {
		return errors.New("ABA couldn't finish every step. Check the alert before trying again")
	}
	if err := resolve(id, note); err != nil {
		return fmt.Errorf("couldn't save the outcome to the alert: %w", err)
	}
	return nil
}

func resumeWhere(frozen []config.FrozenProcess, alertID string, rep *Report) []config.FrozenProcess {
	var keep []config.FrozenProcess
	for _, f := range frozen {
		if alertID != "" && f.AlertID != alertID {
			keep = append(keep, f)
			continue
		}
		if f.PID == 0 || f.CreateTime == 0 {
			rep.bad("couldn't verify the original run of pid %d", f.PID)
			keep = append(keep, f)
			continue
		}
		if !aliveProcess(f.PID, f.CreateTime) {
			continue
		}
		// (It's also held frozen by the service, see procinfo.Hold: that part
		// is let go once it's off the record. See released.)
		if err := resumeProcess(f.PID); err != nil {
			rep.bad("resume pid %d: %v", f.PID, err)
			keep = append(keep, f)
		} else {
			rep.ok("resumed %s (pid %d)", procinfo.BaseName(f.Image), f.PID)
		}
	}
	return keep
}

// released tells the service that frozen processes were just taken off the
// record, so that it lets go of its holds on them: only then do the ones
// that were resumed actually run again. (No service, no holds.)
func released() { svcctl.Send(svcctl.Released) }

// unblockProgram gives a program its internet back (a variable for tests).
var unblockProgram = netguard.UnblockProgram

// unblockOnly is unblockWhere for alert alertID's block of path alone.
func unblockOnly(blocked []config.BlockedProgram, alertID, path string, rep *Report) []config.BlockedProgram {
	var keep, mine []config.BlockedProgram
	for _, b := range blocked {
		if b.AlertID == alertID && strings.EqualFold(b.Path, path) {
			mine = append(mine, b)
		} else {
			keep = append(keep, b)
		}
	}
	return append(keep, unblockWhere(mine, alertID, rep)...)
}

func unblockWhere(blocked []config.BlockedProgram, alertID string, rep *Report) []config.BlockedProgram {
	var keep []config.BlockedProgram
	for _, b := range blocked {
		if alertID != "" && b.AlertID != alertID {
			keep = append(keep, b)
			continue
		}
		if err := unblockProgram(b.Path); err != nil {
			rep.bad("unblock %s: %v", b.Path, err)
			keep = append(keep, b)
		} else {
			rep.ok("internet restored for %s", b.Path)
		}
	}
	return keep
}

// Kill terminates the processes frozen for an alert. The program stays
// blocked, unless it's a signed program that only ran someone's script or
// code (bash ~/Downloads/grab.sh, powershell.exe -File x.ps1, cat that
// grab.sh ran): that block cut off every copy of it, yours too, and what was
// stopped is the script (sharedBlockGoes).
func Kill(alertID string) (*Report, error) {
	rep := &Report{}
	a, err := alerts.Load(alertID)
	if err != nil {
		return rep, err
	}
	// Report missing evidence, but only an unfinished response leaves the
	// decision open. Retrying an already completed Kill cannot recover it.
	evidenceErrors := len(rep.Errors)
	stillCut := false
	err = config.UpdateState(func(st *config.State) error {
		for _, b := range st.Blocked {
			stillCut = stillCut || (b.AlertID == a.ID && a.Process != nil && strings.EqualFold(b.Path, a.Process.Image))
		}
		if sharedBlockGoes(a) {
			st.Blocked = unblockOnly(st.Blocked, a.ID, a.Process.Image, rep)
			stillCut = false
		}
		had := false
		for _, f := range st.Frozen {
			had = had || f.AlertID == a.ID
		}
		keep := endWhere(st.Frozen, a, rep)
		st.Frozen = keep
		if !had {
			endLetRun(a, st, rep)
		}
		return nil
	})
	if err != nil {
		// The state change wasn't saved. Keep the alert actionable, even
		// when part of the work happened before the write failed.
		return rep, err
	}
	released()
	if len(rep.Lines) == 0 && len(rep.Errors) == 0 {
		rep.ok("nothing frozen for this alert (already exited or released)")
	}
	if len(rep.Errors) > evidenceErrors {
		err = errors.New("ABA couldn't finish every step. Check the alert before trying again")
	}
	_, saveErr := alerts.Update(a.ID, func(x *alerts.Alert) { recordKill(x, stillCut, err) })
	if saveErr != nil {
		return rep, errors.Join(err, fmt.Errorf("couldn't save the outcome to the alert: %w", saveErr))
	}
	return rep, err
}

func recordKill(x *alerts.Alert, stillCut bool, err error) {
	x.AddAction(config.ActionKill, err, "by you")
	if err != nil {
		// endWhere keeps the processes it couldn't end on record. The
		// person needs the original decision buttons for a second attempt.
		return
	}
	x.Status, x.Note = "resolved", "killed"
	if x.Verdict.KeepRunning && stillCut {
		// The browser itself stays cut off until the user reconnects it.
		b := alerts.BrowserName(x.ExeName())
		x.Status, x.Note = "open", "killed the program that put its code into "+b+"; "+b+"'s internet stays cut until you give it back"
	}
}

// killProcess and resumeProcess end or let go of one process, aliveProcess
// says whether it still runs (variables for tests).
var (
	killProcess   = procinfo.KillExact
	resumeProcess = procinfo.Resume
	aliveProcess  = procinfo.Alive
	imageOf       = procinfo.ImagePath
)

// endWhere ends what's frozen for alert a (what it can't end is kept on
// record): the caught program, its copies and what it started. What was
// frozen above it, in the chain that started it, is let go instead.
func endWhere(frozen []config.FrozenProcess, a *alerts.Alert, rep *Report) []config.FrozenProcess {
	var keep []config.FrozenProcess
	for _, f := range frozen {
		if f.AlertID != a.ID {
			keep = append(keep, f)
			continue
		}
		// A PID alone may belong to someone else by now. An incomplete
		// frozen record stays actionable without touching an unverified run.
		if f.PID == 0 || f.CreateTime == 0 {
			rep.bad("couldn't verify the original run of pid %d", f.PID)
			keep = append(keep, f)
			continue
		}
		if !aliveProcess(f.PID, f.CreateTime) {
			continue
		}
		if f.Above && !hostOf(a, f.PID) {
			// Above it, in the chain that started it (the PowerShell
			// that started it: perhaps your own terminal): let go,
			// never ended. See config.FrozenProcess Above.
			if err := resumeProcess(f.PID); err != nil {
				rep.bad("let go of %s (pid %d): %v", procinfo.BaseName(f.Image), f.PID, err)
				keep = append(keep, f)
			} else {
				rep.ok("let go of %s (pid %d), which started it: only it and what it started are ended", procinfo.BaseName(f.Image), f.PID)
			}
			continue
		}
		if err := killProcess(f.PID, f.CreateTime, f.Image); err != nil {
			rep.bad("kill pid %d: %v", f.PID, err)
			keep = append(keep, f)
		} else {
			rep.ok("killed %s (pid %d)", procinfo.BaseName(f.Image), f.PID)
		}
	}
	return keep
}

// endLetRun ends the caught run itself when nothing is frozen for alert a
// any more because the person let it run again (Resume) and now says it's
// malware: that run, still going, is what "Kill" means. Only the exact runs
// on record (PID and start time: the alert's program and State.LetRun), and
// never a browser that only had code put into it or a program that only
// hosted it (no LetRun is kept for those either). A run still going that
// can't be told apart for sure (an alert without a start time) isn't ended
// and the kill isn't recorded as done.
func endLetRun(a *alerts.Alert, st *config.State, rep *Report) {
	if a.Verdict.KeepRunning || a.Verdict.Host {
		return
	}
	var runs []config.LetRun
	if p := a.Process; p != nil && p.PID != 0 && p.CreateTime != 0 {
		runs = append(runs, config.LetRun{PID: p.PID, CreateTime: p.CreateTime})
	}
	for _, r := range st.LetRun {
		if r.AlertID == a.ID && r.PID != 0 && r.CreateTime != 0 && !slices.ContainsFunc(runs, func(x config.LetRun) bool { return x.PID == r.PID && x.CreateTime == r.CreateTime }) {
			runs = append(runs, r)
		}
	}
	image := func(pid uint32) string {
		if a.Process != nil && a.Process.PID == pid {
			return a.Process.Image
		}
		return ""
	}
	ended := false
	for _, r := range runs {
		if !aliveProcess(r.PID, r.CreateTime) {
			continue
		}
		ended = true
		if err := killProcess(r.PID, r.CreateTime, image(r.PID)); err != nil {
			rep.bad("kill pid %d, which you had let run again: %v", r.PID, err)
			continue
		}
		name := procinfo.BaseName(image(r.PID))
		if name == "" {
			name = "the program"
		}
		rep.ok("killed %s (pid %d), which you had let run again", name, r.PID)
	}
	if p := a.Process; !ended && p != nil && p.PID != 0 && p.CreateTime == 0 && p.Image != "" {
		if img, err := imageOf(p.PID); err == nil && strings.EqualFold(img, p.Image) {
			rep.bad("%s (pid %d) still runs, and this alert doesn't say when its run started, so ABA can't be sure it's the same run: it isn't ended. If it is, end it in Activity Monitor or Task Manager", procinfo.BaseName(p.Image), p.PID)
		}
	}
}

// hostOf reports whether pid is the program running a's script (alerts.Hosted
// By): that one is the caught program, ended with it.
func hostOf(a *alerts.Alert, pid uint32) bool {
	return a.Process != nil && a.Process.Hosted != nil && a.Process.Hosted.ByPID != 0 && a.Process.Hosted.ByPID == pid
}

// Resume declares an alert a false positive: unfreeze and unblock its program.
func Resume(alertID string) (*Report, error) {
	return resume(alertID, nil, "")
}

// ResumeNoted is Resume with what the alert is to say of the answer (said:
// `aba trust`'s "you trusted this program"), saved in the one write that
// closes it. Saved after it, the run's further reads were added to the
// alert in between and its words went back to "nothing trusted" (final
// test phase, Fedora).
func ResumeNoted(alertID, said string) (*Report, error) {
	return resume(alertID, nil, said)
}

// ResumeTimed uses only the expiring rule. Recording a LetRun would
// quietly cover unrelated baits, children and reads after expiry.
func ResumeTimed(grant config.TimedTrust) (*Report, error) {
	return resume(grant.AlertID, &grant, "")
}

// The alert can acquire new evidence while the service reloads. Never
// release it against a different identity or a wider scope on retry.
func sameTimedCatch(a *alerts.Alert, grant config.TimedTrust) bool {
	r, err := trust.TimedRule(a)
	return err == nil && a.ID == grant.AlertID && r.ID() == grant.Rule.ID()
}

func resume(alertID string, grant *config.TimedTrust, said string) (*Report, error) {
	a, err := alerts.Load(alertID)
	if err != nil {
		return &Report{}, err
	}
	rep := &Report{}
	// "It was me (my session)", "It's mine" or a timed trust while someone
	// is still connected with the keyboard at the other end: refused (round
	// 5; round 6: every answer that lets it run). The answer could be the
	// remote person's own click, or said on their say-so on the phone.
	if err := LetRunGate(a); err != nil {
		return rep, err
	}
	// The rest of this run is part of this alert (its further bait reads
	// are added to it, quietly): on record before it runs again, so that
	// ABA knows before its next step (see config.State.LetRun).
	if grant == nil {
		if err := noteRun(a); err != nil {
			return rep, fmt.Errorf("couldn't record the decision before resuming: %w", err)
		}
	}
	err = config.UpdateState(func(st *config.State) error {
		if grant != nil && (!sameTimedCatch(a, *grant) || !grant.Active()) {
			return errors.New("the catch or its temporary trust is no longer active")
		}
		st.Frozen = resumeWhere(st.Frozen, a.ID, rep)
		if m := sessionOf(a); m != nil && grant == nil {
			// "It was me": the person's own remote session. Quiet about
			// bait opens for the rest of it (the engine's remotecut.go).
			st.NoteRemoteMine(m.Tool, a.ID, time.Now())
			rep.ok("the %s session is yours: no more alerts about it until it ends", m.Tool)
		}
		if a.Verdict.KeepRunning && a.Did(config.ActionKill) && a.Process != nil {
			// The program that put its code into the browser was killed: only
			// the browser gets its internet back. Its file stays cut off, as
			// for every program you killed (it may come back from a Run key).
			st.Blocked = unblockOnly(st.Blocked, a.ID, a.Process.Image, rep)
		} else {
			st.Blocked = unblockWhere(st.Blocked, a.ID, rep)
		}
		return nil
	})
	if err != nil {
		return rep, fmt.Errorf("couldn't update ABA's records: %w", err)
	}
	released()
	// `aba resume` is "not sure: let it run again, without trusting it", and
	// the popup's "It's mine: unfreeze it (this time only)" runs it too.
	if grant != nil {
		return rep, rep.finish(a.ID, "you trusted this program temporarily "+grant.Description(), markResolved)
	}
	note := "let run again by you (nothing trusted)"
	if m := a.Verdict.Remote; m != nil {
		note = "you said the " + m.Tool + " session was yours: the program and " + m.Tool + " can run again"
	} else if m := a.Verdict.SessionCut; m != nil {
		note = "you said the " + m.Tool + " session and the program were yours: both can run again"
	}
	if a.Verdict.KeepRunning {
		note = "you gave " + alerts.BrowserName(a.ExeName()) + " its internet back (nothing trusted)"
		if inj := alerts.InjectorNames(a); len(inj) > 0 && !a.Did(config.ActionKill) {
			note += ", and let " + strings.Join(inj, ", ") + " run again"
		}
	}
	if said != "" {
		note = said
	}
	return rep, rep.finish(a.ID, note, markResolved)
}

// noteRun puts a's run on record as answered by the person (It's mine, Let
// it run): its program and what was frozen with it, by number and start.
// Never the browser you use (KeepRunning, Host): it runs on for days, and
// code inside it is what was caught. Before the run is let go, in a write of
// its own (resumeWhere lets it go inside the next one, before that's saved).
func noteRun(a *alerts.Alert) error {
	if a.Verdict.KeepRunning || a.Verdict.Host {
		return nil
	}
	return config.UpdateState(func(st *config.State) error {
		st.NoteLetRun(a.ID, runsOf(a, st), time.Now())
		return nil
	})
}

// runsOf is a's run: its program and what was frozen for it.
func runsOf(a *alerts.Alert, st *config.State) []config.LetRun {
	owner := ""
	if len(a.Baits) != 0 {
		owner = a.Baits[0].AccountID
	}
	var runs []config.LetRun
	if p := a.Process; p != nil && p.PID != 0 && p.CreateTime != 0 {
		runs = append(runs, config.LetRun{AccountID: owner, PID: p.PID, CreateTime: p.CreateTime})
	}
	for _, f := range st.Frozen {
		if f.AlertID == a.ID && f.PID != 0 && f.CreateTime != 0 && !slices.ContainsFunc(runs, func(r config.LetRun) bool { return r.PID == f.PID && r.CreateTime == f.CreateTime }) {
			runs = append(runs, config.LetRun{AccountID: owner, PID: f.PID, CreateTime: f.CreateTime})
		}
	}
	return runs
}

func markResolved(alertID, note string) error {
	if alertID != "" {
		_, err := alerts.Update(alertID, func(a *alerts.Alert) { a.Status, a.Note = "resolved", note })
		return err
	}
	list, err := alerts.List(200)
	if err != nil {
		return err
	}
	for _, a := range list {
		if a.Status == "open" && (a.Did(config.ActionFreeze) || a.Did(config.ActionIsolate) || a.Did(config.ActionBlockProgram) || a.Did(config.ActionDisableAdapters)) {
			_, saveErr := alerts.Update(a.ID, func(x *alerts.Alert) {
				if x.Status == "open" {
					x.Status, x.Note = "resolved", note
				}
			})
			err = errors.Join(err, saveErr)
		}
	}
	return err
}

// sharedBlockGoes: a's program is a signed one that ran someone's script or
// code (alerts.Hosted), so the catch's block of its file cut off every copy
// of it (on Windows a firewall rule for powershell.exe, all of them): once
// the script is dealt with, that block goes. Not for the browser you use
// (KeepRunning: its internet stays cut until you give it back).
func sharedBlockGoes(a *alerts.Alert) bool {
	return a.Process != nil && a.Process.Hosted != nil && a.Process.Signature.Valid && !a.Verdict.KeepRunning
}

// sessionOf is the remote session alert a's "It was me" is about: one cut
// because a bait was opened in it, or (round 4) because a program started
// in it was caught on its own. nil: none.
func sessionOf(a *alerts.Alert) *classify.RemoteMark {
	if a.Verdict.Remote != nil {
		return a.Verdict.Remote
	}
	return a.Verdict.SessionCut
}

// LetRunGate is THE check every answer that lets the program of any of
// alerts run again, or trusts it, makes first, before anything is saved,
// resumed or let go: "It was me (my session)", "It's mine" (once, for good,
// on several), a timed trust, Resume, Release and Release all (round 7: one
// function, so a new way of answering can't forget it). On an alert about a
// remote session (Verdict.Remote or SessionCut) it is refused while someone
// is connected with the keyboard at the other end (remotelive): the answer
// could be theirs, or given on their say-so on the phone. Killing it is
// never refused.
func LetRunGate(as ...*alerts.Alert) error {
	for _, a := range as {
		if a == nil || sessionOf(a) == nil {
			continue
		}
		if l, live := RemoteKeysLive(); live {
			return remotelive.Refusal(l)
		}
	}
	return nil
}

// RefuseWhileConnected is LetRunGate (its earlier name, for callers that
// save a trust rule).
func RefuseWhileConnected(as ...*alerts.Alert) error { return LetRunGate(as...) }

// RemoteKeysLive reads the service's published session state.
var RemoteKeysLive = func() (remotelive.Live, bool) {
	st, err := config.LoadPublic()
	return remotelive.Live{}, err == nil && st != nil && st.RemoteKeys
}
