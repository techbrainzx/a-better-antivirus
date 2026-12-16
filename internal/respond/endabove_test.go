package respond

import (
	"errors"
	"slices"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestFailedKillLeavesAlertActionable(t *testing.T) {
	a := &alerts.Alert{ID: "a", Kind: alerts.KindRead, Status: "open", Process: &alerts.Process{PID: 19, Image: "app.exe"}}
	st := &config.State{Frozen: []config.FrozenProcess{{AlertID: a.ID, PID: 19}}}
	recordKill(a, false, errors.New("couldn't end program"))
	if a.Status != "open" || a.Did(config.ActionKill) || !slices.Contains(alerts.Answers(a, st), "kill") {
		t.Errorf("failed attempt marked resolved: %+v", a)
	}
	recordKill(a, false, nil)
	if a.Status != "resolved" || !a.Did(config.ActionKill) {
		t.Errorf("success not recorded: %+v", a)
	}
}

// "End it" (aba kill) ends the caught program, its copies and what it
// started, never what was frozen above it in the chain that started it (test
// beta.19: the PowerShell above photo-sync1.exe, which on a real PC can be
// your own terminal): that is let go. The host running the alert's own
// script is the caught program, ended whatever its record says.
func TestKillLetsGoOfWhatStartedIt(t *testing.T) {
	var killed, resumed []uint32
	wasK, wasR, wasA := killProcess, resumeProcess, aliveProcess
	killProcess = func(pid uint32, _ int64, _ string) error { killed = append(killed, pid); return nil }
	resumeProcess = func(pid uint32) error { resumed = append(resumed, pid); return nil }
	aliveProcess = func(pid uint32, ct int64) bool { return pid != 1 }
	defer func() { killProcess, resumeProcess, aliveProcess = wasK, wasR, wasA }()

	a := &alerts.Alert{ID: "e99c", Process: &alerts.Process{PID: 6492, Image: `C:\Users\bob\Downloads\photo-sync1.exe`}}
	frozen := []config.FrozenProcess{
		{PID: 9116, AlertID: "e99c"}, {PID: 6492, AlertID: "e99c"}, {PID: 8512, AlertID: "e99c"},
		{PID: 5400, AlertID: "e99c", Above: true}, {PID: 5000, AlertID: "e99c", Above: true},
		{PID: 1, AlertID: "e99c", Above: true}, // (gone since)
		{PID: 7000, AlertID: "other"},
	}
	for i := range frozen {
		frozen[i].CreateTime = int64(i + 1)
	}
	rep := &Report{}
	keep := endWhere(frozen, a, rep)
	slices.Sort(killed)
	slices.Sort(resumed)
	if !slices.Equal(killed, []uint32{6492, 8512, 9116}) || !slices.Equal(resumed, []uint32{5000, 5400}) {
		t.Fatalf("killed %v resumed %v", killed, resumed)
	}
	if len(keep) != 1 || keep[0].AlertID != "other" || len(rep.Errors) != 0 {
		t.Fatalf("kept %+v, report %+v", keep, rep)
	}

	killed, resumed = nil, nil
	a.Process.Hosted = &alerts.Hosted{Kind: "script", Path: `C:\Users\bob\Downloads\grab.ps1`, ByPID: 5400}
	endWhere(frozen, a, &Report{})
	if !slices.Contains(killed, 5400) || slices.Contains(resumed, 5400) {
		t.Fatalf("the script's own host: killed %v resumed %v", killed, resumed)
	}
}

func TestKillRefusesUnverifiedFrozenRun(t *testing.T) {
	prevKill, prevAlive, prevResume := killProcess, aliveProcess, resumeProcess
	t.Cleanup(func() { killProcess, aliveProcess, resumeProcess = prevKill, prevAlive, prevResume })
	aliveProcess = func(pid uint32, ct int64) bool { return true }
	resumeProcess = func(uint32) error { t.Fatal("resumed an unverified process"); return nil }
	calls := 0
	killProcess = func(pid uint32, ct int64, img string) error {
		calls++
		if pid != 25 || ct != 92 || img != "original.exe" {
			t.Fatalf("wrong identity %d %d %q", pid, ct, img)
		}
		return errors.New("identity changed")
	}
	a := &alerts.Alert{ID: "alert"}
	frozen := []config.FrozenProcess{{AlertID: "alert", PID: 24, Above: true}, {AlertID: "alert", PID: 25, CreateTime: 92, Image: "original.exe"}, {AlertID: "alert", PID: 26}}
	r := &Report{}
	keep := endWhere(frozen, a, r)
	if calls != 1 || len(keep) != 3 || len(r.Errors) != 3 || len(r.Lines) != 0 {
		t.Fatalf("calls=%d, kept=%+v, report=%+v", calls, keep, r)
	}
}

// "Let it run" then "End it" (test 2026-12-14: aba resume, then aba kill):
// nothing is frozen any more, and the caught run, still going, is ended:
// the exact runs on record only (the alert's program, State.LetRun), never
// a browser that only had code put into it; a run that can't be told apart
// for sure is left alone and the kill isn't done.
func TestKillEndsTheRunYouLetGo(t *testing.T) {
	var killed []uint32
	wasK, wasA, wasI := killProcess, aliveProcess, imageOf
	killProcess = func(pid uint32, ct int64, _ string) error {
		if ct != 77 && ct != 88 {
			t.Fatalf("pid %d ended with start time %d", pid, ct)
		}
		killed = append(killed, pid)
		return nil
	}
	alive := true
	aliveProcess = func(pid uint32, ct int64) bool { return alive && (ct == 77 || ct == 88) }
	imageOf = func(pid uint32) (string, error) { return "/Users/admin/lab/g5", nil }
	defer func() { killProcess, aliveProcess, imageOf = wasK, wasA, wasI }()

	st := &config.State{LetRun: []config.LetRun{{AlertID: "e12e", PID: 19013, CreateTime: 88}, {AlertID: "other", PID: 5, CreateTime: 77}}}
	a := &alerts.Alert{ID: "e12e", Process: &alerts.Process{PID: 19012, CreateTime: 77, Image: "/Users/admin/lab/g5"}}
	rep := &Report{}
	endLetRun(a, st, rep)
	slices.Sort(killed)
	if !slices.Equal(killed, []uint32{19012, 19013}) || len(rep.Lines) != 2 || len(rep.Errors) != 0 {
		t.Fatalf("killed %v, report %+v", killed, rep)
	}

	killed = nil
	alive = false // (it ended by itself since)
	endLetRun(a, &config.State{}, &Report{})
	alive = true
	a.Verdict.KeepRunning = true // (a browser that had code put in: never ended)
	endLetRun(a, st, &Report{})
	a.Verdict.KeepRunning = false
	a.Process.CreateTime = 0 // (an alert without a start time: not sure it's the same run)
	rep = &Report{}
	endLetRun(a, &config.State{}, rep)
	if len(killed) != 0 {
		t.Fatalf("ended %v", killed)
	}
	if len(rep.Errors) != 1 {
		t.Fatalf("a run that may be the same one, left running, must keep the alert open: %+v", rep)
	}
}
