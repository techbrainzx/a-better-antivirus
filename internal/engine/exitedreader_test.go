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
)

// exitedOps is a fake system where some readers have ended before ABA looked,
// and ABA's record of program starts says what it saw of them.
type exitedOps struct {
	*realOps
	gone    map[uint32]bool // ended: no image, no create time
	started map[uint32]recorded
	more    []uint32 // roots SuspendMore was asked to freeze
}

type recorded struct {
	ct      int64
	image   string
	cmdline string
	by      []procinfo.Ancestor // what started it, parent first
}

func newGoneOps(ops *realOps) *exitedOps {
	return &exitedOps{realOps: ops, gone: map[uint32]bool{}, started: map[uint32]recorded{}}
}

func (g *exitedOps) CreateTime(pid uint32) int64 {
	if g.gone[pid] {
		return 0
	}
	return g.realOps.CreateTime(pid)
}
func (g *exitedOps) StartOf(pid uint32, _ time.Time) (int64, string) {
	r, ok := g.started[pid]
	if !ok {
		return 0, ""
	}
	return r.ct, r.image
}
func (g *exitedOps) Lineage(pid uint32, ct int64) []procinfo.Ancestor {
	if r, ok := g.started[pid]; ok && r.ct == ct {
		return r.by
	}
	return nil
}
func (g *exitedOps) RecordedCommandLine(pid uint32, ct int64) string {
	if r, ok := g.started[pid]; ok && r.ct == ct {
		return r.cmdline
	}
	return ""
}

// StartCommandLine: the same record, as the exited view asks for it
// (recordedCmd, scriptpin.go).
func (g *exitedOps) StartCommandLine(pid uint32, ct int64) string {
	return g.RecordedCommandLine(pid, ct)
}
func (g *exitedOps) SuspendMore(root uint32, already []uint32) []uint32 {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.more = append(g.more, root)
	g.suspended = append(g.suspended, root)
	return []uint32{root}
}

// The gap of 2026-12-10: a tool that reads SSH, AWS and Google Cloud keys
// and ends within a millisecond. The record of program starts names it (a
// program in Downloads) and what started it (a fake app in Downloads,
// still running): it's judged as that, the fake app is frozen and cut
// off, and the catch says it had already finished.
func TestExitedKeyReaderIsNamedFromTheRecord(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	g := newGoneOps(ops)
	e.Ops = g
	ds := devStores(t)
	u := realUser()
	reader, app := filepath.Join(u.Downloads, "free-game", "check"), filepath.Join(u.Downloads, "free-game", "launcher")
	if runtime.GOOS == "windows" {
		reader, app = reader+".exe", app+".exe"
	}
	const pid, starter = 52101, 52100
	g.gone[pid] = true
	ops.images[starter] = app
	g.started[pid] = recorded{ct: 777, image: reader, by: []procinfo.Ancestor{{PID: starter, Image: app, CreateTime: ops.CreateTime(starter)}}}
	now := time.Now()
	// (The service hands the read on without a program: it was gone.)
	for i, k := range []string{"ssh", "aws", "gcloud"} {
		e.HandleRealRead(devRead(ds[k], pid, "", now.Add(time.Duration(i)*time.Millisecond)))
	}
	as := ops.alerts()
	if len(as) != 1 {
		t.Fatalf("%d alerts (%s); logs %q", len(as), alertWords(as), ops.logs)
	}
	a := as[0]
	if a.Process == nil || !a.Process.Exited || a.Process.Image != reader || a.Tier != config.TierCritical {
		t.Fatalf("process %+v, tier %s", a.Process, a.Tier)
	}
	if !ops.frozen(starter) || ops.frozen(pid) {
		t.Fatalf("frozen %v (what started it: %d)", ops.suspended, starter)
	}
	m := a.Verdict.RealData
	if m == nil || !m.Gone || m.From != "downloads" || len(m.Also) != 2 {
		t.Fatalf("real %+v", m)
	}
	want := "It read your SSH keys, AWS keys and Google Cloud keys within a second and had already finished when ABA saw it. A program from your Downloads folder going through several kinds of developer keys at once is what a stealer does, so ABA froze what started it and cut its internet. Revoke each of them and make new ones"
	if r := a.Verdict.Reasons[0]; r != want {
		t.Errorf("reason\n%q\nwant\n%q", r, want)
	}
	if !a.Did(config.ActionFreeze) {
		t.Errorf("actions %+v", a.Actions)
	}
}

// Nothing left running that's part of it (it was started by your
// terminal): nothing frozen, the catch still raised, and it says so.
func TestExitedKeyReaderNothingToFreeze(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	g := newGoneOps(ops)
	e.Ops = g
	ds := devStores(t)
	reader := downloaded()
	const pid = 52201
	g.gone[pid] = true
	g.started[pid] = recorded{ct: 778, image: reader}
	now := time.Now()
	for i, k := range []string{"ssh", "aws", "gcloud"} {
		e.HandleRealRead(devRead(ds[k], pid, "", now.Add(time.Duration(i)*time.Millisecond)))
	}
	as := ops.alerts()
	if len(as) != 1 || len(ops.suspended) != 0 {
		t.Fatalf("%d alerts (%s), frozen %v", len(as), alertWords(as), ops.suspended)
	}
	r := as[0].Verdict.Reasons[0]
	if !strings.Contains(r, "had already finished when ABA saw it") || !strings.HasSuffix(r, "is what a stealer does: revoke each of them and make new ones") || strings.Contains(r, "froze") {
		t.Errorf("reason %q", r)
	}
}

// A script host that has ended (node, python) is judged by the script the
// record kept for it: one from Downloads is a stealer's way, one from your
// project isn't.
func TestExitedScriptHostJudgedByItsRecordedScript(t *testing.T) {
	node := "/usr/bin/node-22"
	q := "'"
	if runtime.GOOS == "windows" {
		node, q = `C:\Program Files\nodejs\node.exe`, `"`
	}
	u := realUser()
	// (Round 3, 2026-12-14: the project's script going through a third key
	// kind in a day is held, one click, "Was this you?"; the one from
	// Downloads is the burst rule's, frozen in its words.)
	for _, c := range []struct {
		script string
		burst  bool
	}{
		{filepath.Join(u.Downloads, "cloud tool", "grab.js"), true},
		{filepath.Join(u.Profile, "projects", "shop", "deploy.js"), false},
	} {
		e, ops, _ := realLevel(t, config.RealDataStandard)
		g := newGoneOps(ops)
		e.Ops = g
		ds := devStores(t)
		const pid = 52301
		g.gone[pid] = true
		g.started[pid] = recorded{ct: 779, image: node, cmdline: node + " " + q + c.script + q}
		now := time.Now()
		for i, k := range []string{"ssh", "aws", "gcloud"} {
			e.HandleRealRead(devRead(ds[k], pid, "", now.Add(time.Duration(i)*time.Millisecond)))
		}
		var crit []*alerts.Alert
		for _, a := range ops.alerts() {
			if a.Tier == config.TierCritical {
				crit = append(crit, a)
			}
		}
		if len(crit) != 1 || (crit[0].Verdict.Budget == nil) != c.burst {
			t.Errorf("%s: want one catch, burst %v (%s; logs %q)", c.script, c.burst, alertWords(ops.alerts()), ops.logs)
		}
	}
}

// Not even the record knows it: each read is a line in the log, and the
// reads that would make a stealer of a program raise one warning (never
// nothing). One kind alone: only the line.
func TestNamelessKeyReaderWarns(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	g := newGoneOps(ops)
	e.Ops = g
	ds := devStores(t)
	const pid, alone = 52401, 52402
	g.gone[pid], g.gone[alone] = true, true
	now := time.Now()
	e.HandleRealRead(devRead(ds["ssh"], alone, "", now))
	if len(ops.alerts()) != 0 {
		t.Fatalf("one kind alone: %s", alertWords(ops.alerts()))
	}
	for i, k := range []string{"ssh", "aws", "gcloud", "kube"} {
		e.HandleRealRead(devRead(ds[k], pid, "", now.Add(time.Duration(i)*time.Millisecond)))
	}
	as := ops.alerts()
	if len(as) != 1 {
		t.Fatalf("%d alerts: %s", len(as), alertWords(as))
	}
	a := as[0]
	if a.Kind != alerts.KindRead || a.Tier != config.TierWarn || a.Process != nil || len(ops.suspended) != 0 {
		t.Fatalf("alert %+v, frozen %v", a, ops.suspended)
	}
	if a.Title != "Something read your SSH keys, AWS keys and Google Cloud keys and had already finished" {
		t.Errorf("title %q", a.Title)
	}
	if !strings.Contains(a.Summary, "couldn't tell which program it was") || !strings.HasSuffix(a.Summary, "revoke each of them and make new ones.") {
		t.Errorf("summary %q", a.Summary)
	}
	lines := 0
	for _, l := range ops.logs {
		if strings.Contains(l, "had ended before ABA could see which program it was") {
			lines++
		}
	}
	if lines != 5 {
		t.Errorf("%d log lines for 5 unnamed reads: %q", lines, ops.logs)
	}
}

// A reader that's still running is never taken for one that ended, nor
// one the record names as another program.
func TestExitedReaderOnlyWhenGone(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	g := newGoneOps(ops)
	e.Ops = g
	const running, other = 52501, 52502
	g.started[running] = recorded{ct: 1, image: downloaded()}
	if ct, _ := e.exitedReader(devRead(devStores(t)["ssh"], running, "", time.Now())); ct != 0 {
		t.Error("a running reader taken for an exited one")
	}
	g.gone[other] = true
	g.started[other] = recorded{ct: 2, image: "/usr/bin/other"}
	if ct, _ := e.exitedReader(devRead(devStores(t)["ssh"], other, downloaded(), time.Now())); ct != 0 {
		t.Error("the record's other program taken for the event's")
	}
}
