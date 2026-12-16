package engine

import (
	"errors"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// detOps is a computer in a fake sequence: which processes run (PID ->
// creation time and program), what the record of process starts says each
// started, and what was frozen, resumed, and on record when.
type detOps struct {
	Ops
	cts       map[uint32]int64
	images    map[uint32]string
	offspring map[uint32][]Offspring
	tree      map[uint32][]uint32 // what each runs now as its own children (SuspendMore freezes those too)
	self      map[string]bool
	elevated  map[uint32]bool
	otherSess map[uint32]bool
	state     config.State
	suspended []uint32
	resumed   []uint32
	// onSuspend runs as each process is frozen (to look at the state then,
	// or to have the PID go to someone else).
	onSuspend func(pid uint32)
}

func newDetOps() *detOps {
	return &detOps{cts: map[uint32]int64{}, images: map[uint32]string{}, offspring: map[uint32][]Offspring{},
		tree: map[uint32][]uint32{}, self: map[string]bool{}, elevated: map[uint32]bool{}, otherSess: map[uint32]bool{}}
}

func (d *detOps) run(pid uint32, ct int64, image string) {
	d.cts[pid], d.images[pid] = ct, image
}
func (d *detOps) CreateTime(pid uint32) int64 { return d.cts[pid] }
func (d *detOps) ImagePath(pid uint32) (string, error) {
	if img, ok := d.images[pid]; ok {
		return img, nil
	}
	return "", errors.New("gone")
}
func (d *detOps) Offspring(pid uint32, ct int64) []Offspring {
	if d.cts[pid] != ct && ct != -1 {
		return nil // (asked about by a creation time the record doesn't have)
	}
	return d.offspring[pid]
}
func (d *detOps) SuspendMore(root uint32, already []uint32) []uint32 {
	if _, ok := d.cts[root]; !ok || hasPID(already, root) {
		return nil
	}
	out := []uint32{root}
	if d.onSuspend != nil {
		d.onSuspend(root)
	}
	for _, k := range d.tree[root] {
		if !hasPID(already, k) {
			out = append(out, k)
		}
	}
	d.suspended = append(d.suspended, out...)
	return out
}
func (d *detOps) Resume(pids []uint32)                           { d.resumed = append(d.resumed, pids...) }
func (d *detOps) IsSelf(image string) bool                       { return d.self[image] }
func (d *detOps) UserSession(pid uint32) bool                    { return !d.otherSess[pid] }
func (d *detOps) Elevated(pid uint32) bool                       { return d.elevated[pid] }
func (d *detOps) Verify(string) provenance.Result                { return provenance.Result{} }
func (d *detOps) Logf(string, ...any)                            {}
func (d *detOps) UpdateState(fn func(*config.State) error) error { return fn(&d.state) }

func detEngine() (*Engine, *detOps) {
	ops := newDetOps()
	e := New(ops, 1)
	e.classifier = &classify.Classifier{}
	return e, ops
}

// freezeAll is a judge that freezes everything it's asked about.
func freezeAll(Offspring, string) detachedAct { return detachedFreeze }

// A stealer's script (pid 200, frozen) had double-forked a python worker
// (202) through a bash that exited at once (201). The worker isn't in the
// script's tree any more, but the record says whose it is: it's frozen
// with the catch, with what it runs (203), on record as pending while
// it's frozen and off it once the alert holds it. Another python3 the
// person runs (300), the same program, is never touched.
func TestDetachedWorkerFrozen(t *testing.T) {
	e, ops := detEngine()
	now := time.Now()
	ops.run(200, 2000, "/home/a/Downloads/grab.sh")
	ops.run(202, 2020, "/usr/bin/python3")
	ops.run(203, 2030, "/usr/bin/curl")
	ops.run(300, 3000, "/usr/bin/python3")
	ops.tree[202] = []uint32{203}
	ops.offspring[200] = []Offspring{
		{PID: 201, PPID: 200, Image: "bash", Started: now.Add(-time.Minute), Exited: true, Depth: 1},
		{PID: 202, PPID: 201, Image: "bash", Started: now.Add(-time.Minute), CreateTime: 2020, Depth: 2},
	}
	var pendingAtFreeze []config.FrozenProcess
	ops.onSuspend = func(uint32) { pendingAtFreeze = append([]config.FrozenProcess(nil), ops.state.Pending...) }
	roots := e.detachedRoots(classify.Verdict{Tier: config.TierCritical}, 200, 2000, []uint32{200}, nil, nil)
	res := e.freezeDetached(roots, []uint32{200}, now, freezeAll)
	if !samePIDList(res.frozen, []uint32{202, 203}) || len(res.names) != 1 || res.names[0] != "python3 (pid 202)" {
		t.Fatalf("frozen %v, named %v", res.frozen, res.names)
	}
	if res.info == nil || len(res.info.Frozen) != 1 || res.info.Frozen[0].PID != 202 || res.info.Frozen[0].Image != "/usr/bin/python3" {
		t.Fatalf("on the catch: %+v", res.info)
	}
	if hasPID(ops.suspended, 300) {
		t.Fatal("the person's own python3 was frozen")
	}
	// Service restart mid-catch: it was on record as pending the moment it
	// was frozen (resumePending lets go of what's pending and not frozen
	// for an alert), and is taken off once the alert has it.
	if len(pendingAtFreeze) != 1 || pendingAtFreeze[0].PID != 202 || pendingAtFreeze[0].CreateTime != 2020 {
		t.Fatalf("pending when frozen: %+v", pendingAtFreeze)
	}
	if len(ops.state.Pending) != 2 {
		t.Fatalf("pending before the alert is saved: %+v", ops.state.Pending)
	}
	for _, f := range res.pending {
		f()
	}
	if len(ops.state.Pending) != 0 {
		t.Fatalf("pending after: %+v", ops.state.Pending)
	}
}

// The record lists a process that has a PID used again since (its live
// start isn't the record's: CreateTime 0 from Ops.Offspring), or that went
// to someone else between the look and the freeze: neither stranger stays
// frozen. And nothing is followed through a process left running.
func TestDetachedPIDReuseNeverFreezesAStranger(t *testing.T) {
	e, ops := detEngine()
	now := time.Now()
	ops.run(200, 2000, "/tmp/x")
	ops.run(202, 9999, "/usr/bin/python3") // someone else's now
	ops.run(204, 2040, "/usr/bin/bash")
	ops.run(205, 2050, "/usr/bin/firefox")
	ops.run(206, 2060, "/usr/bin/bash") // started by firefox
	ops.offspring[200] = []Offspring{
		{PID: 202, PPID: 200, Started: now.Add(-time.Minute), Exited: true, Depth: 1}, // (what the service says of a reused PID)
		{PID: 204, PPID: 200, Started: now.Add(-time.Minute), CreateTime: 2040, Depth: 1},
		{PID: 205, PPID: 200, Started: now.Add(-time.Minute), CreateTime: 2050, Depth: 1},
		{PID: 206, PPID: 205, Started: now.Add(-time.Minute), CreateTime: 2060, Depth: 2},
	}
	// 204 exits and its PID is taken the moment it's frozen.
	ops.onSuspend = func(pid uint32) {
		if pid == 204 {
			ops.cts[204] = 7777
		}
	}
	judge := func(o Offspring, img string) detachedAct {
		if img == "/usr/bin/firefox" {
			return detachedLeave
		}
		return detachedFreeze
	}
	res := e.freezeDetached([]detachedRoot{{200, 2000}}, []uint32{200}, now, judge)
	if len(res.frozen) != 0 || !hasPID(ops.resumed, 204) || hasPID(ops.suspended, 202) || hasPID(ops.suspended, 206) {
		t.Fatalf("frozen %v, suspended %v, resumed %v", res.frozen, ops.suspended, ops.resumed)
	}
	if res.info == nil || len(res.info.Left) != 1 || res.info.Left[0].PID != 205 {
		t.Fatalf("left running: %+v", res.info)
	}
	for _, f := range res.pending {
		f()
	}
	if len(ops.state.Pending) != 0 {
		t.Fatalf("pending after: %+v", ops.state.Pending)
	}
}

// What's protected is never frozen: ABA itself, PIDs 0 and 4 and ABA's
// own, another session's or an administrator's process, the terminal a
// typed command came from, and one frozen for another catch.
func TestDetachedNeverProtected(t *testing.T) {
	e, ops := detEngine()
	now := time.Now()
	v := classify.Verdict{Tier: config.TierCritical, Session: procinfo.Ancestor{PID: 30, CreateTime: 300}}
	ops.run(200, 2000, "/tmp/x")
	for pid, img := range map[uint32]string{1: "/x/aba", 4: "System", 10: "/opt/aba/aba", 11: "/usr/bin/sshd", 12: "/usr/bin/bash", 30: "/bin/zsh", 40: "/usr/bin/python3"} {
		ops.run(pid, int64(pid)*100, img)
	}
	e.RegisterOwn(10, 1000) // (a program ABA's service started: own.go)
	ops.otherSess[11] = true
	ops.elevated[12] = true
	ops.state.Frozen = []config.FrozenProcess{{PID: 40, CreateTime: 4000, AlertID: "other"}}
	var list []Offspring
	for _, pid := range []uint32{1, 4, 10, 11, 12, 30, 40} {
		list = append(list, Offspring{PID: pid, PPID: 200, Started: now.Add(-time.Minute), CreateTime: int64(pid) * 100, Depth: 1})
	}
	ops.offspring[200] = list
	res := e.freezeDetached([]detachedRoot{{200, 2000}}, []uint32{200}, now, e.detachedJudge(e.classifier, v))
	if len(ops.suspended) != 0 || res.info != nil {
		t.Fatalf("suspended %v, on the catch %+v", ops.suspended, res.info)
	}
}

// Limits: what started more than an hour before the catch isn't frozen,
// and no more than detachedFreezeMax are.
func TestDetachedLimits(t *testing.T) {
	e, ops := detEngine()
	now := time.Now()
	ops.run(200, 2000, "/tmp/x")
	var list []Offspring
	ops.run(500, 5000, "/usr/bin/python3")
	list = append(list, Offspring{PID: 500, PPID: 200, Started: now.Add(-2 * time.Hour), CreateTime: 5000, Depth: 1})
	for i := uint32(0); i < detachedFreezeMax+5; i++ {
		pid := 1000 + i
		ops.run(pid, int64(pid), "/usr/bin/sleep")
		list = append(list, Offspring{PID: pid, PPID: 200, Started: now.Add(-time.Minute), CreateTime: int64(pid), Depth: 1})
	}
	ops.offspring[200] = list
	res := e.freezeDetached([]detachedRoot{{200, 2000}}, []uint32{200}, now, freezeAll)
	if len(res.frozen) != detachedFreezeMax || hasPID(res.frozen, 500) {
		t.Fatalf("frozen %d: %v", len(res.frozen), res.frozen)
	}
	// The 5 over the limit still run: the catch says so (never left out quietly).
	if res.info == nil || res.info.More != 5 {
		t.Fatalf("more = %+v, want 5", res.info)
	}
}

// 40 double-forked workers: each comes with the process that started it and
// exited, so the record lists 80. The list is long enough for the limit to be
// reached, and what's over it is counted; a list cut short counts too.
func TestDetachedFortyWorkersAreFrozenOrCounted(t *testing.T) {
	e, ops := detEngine()
	now := time.Now()
	ops.run(200, 2000, "/tmp/x")
	var list []Offspring
	for i := uint32(0); i < 40; i++ {
		mid, pid := 3000+2*i, 3001+2*i
		list = append(list, Offspring{PID: mid, PPID: 200, Started: now.Add(-time.Minute), Exited: true, Depth: 1})
		ops.run(pid, int64(pid), "/usr/bin/perl")
		list = append(list, Offspring{PID: pid, PPID: mid, Started: now.Add(-time.Minute), CreateTime: int64(pid), Depth: 2})
	}
	ops.offspring[200] = list
	res := e.freezeDetached([]detachedRoot{{200, 2000}}, []uint32{200}, now, freezeAll)
	if len(res.frozen) != detachedFreezeMax || res.info == nil || res.info.More != 40-detachedFreezeMax {
		t.Fatalf("frozen %d, info %+v", len(res.frozen), res.info)
	}
	// A list the record cut short (DetachedMax): at least one more is said.
	e2, ops2 := detEngine()
	ops2.run(200, 2000, "/tmp/x")
	var full []Offspring
	for i := uint32(0); i < DetachedMax; i++ {
		full = append(full, Offspring{PID: 5000 + i, PPID: 200, Started: now.Add(-time.Minute), Exited: true, Depth: 1})
	}
	ops2.offspring[200] = full
	res2 := e2.freezeDetached([]detachedRoot{{200, 2000}}, []uint32{200}, now, freezeAll)
	if res2.info == nil || res2.info.More != 1 || len(res2.frozen) != 0 {
		t.Fatalf("cut short: frozen %v, info %+v", res2.frozen, res2.info)
	}
}

// Whose offspring are looked for: the reader and what's frozen with it,
// never the interactive shell a typed command came from or a helper the
// system ran; a typed command (or a coding agent's) has only its own.
func TestDetachedRoots(t *testing.T) {
	e, ops := detEngine()
	for pid := uint32(20); pid <= 25; pid++ {
		ops.run(pid, int64(pid)*10, "/x")
	}
	pids := func(rs []detachedRoot) []uint32 {
		var out []uint32
		for _, r := range rs {
			out = append(out, r.pid)
		}
		return out
	}
	zsh := procinfo.Ancestor{PID: 21, CreateTime: 210}
	critical := classify.Verdict{Tier: config.TierCritical}
	if got := pids(e.detachedRoots(critical, 20, 200, []uint32{20, 22, 23, 24}, []uint32{23}, func(p uint32) bool { return p == 24 })); !samePIDList(got, []uint32{20, 22}) {
		t.Fatalf("roots %v", got)
	}
	typed := classify.Verdict{Tier: config.TierCritical, Typed: true, Session: zsh}
	if got := pids(e.detachedRoots(typed, 20, 200, []uint32{20, 21, 22}, nil, nil)); !samePIDList(got, []uint32{20}) {
		t.Fatalf("typed: %v", got)
	}
	// (macOS: cat had exited, and the read was put on the zsh it ran in.)
	if got := pids(e.detachedRoots(typed, 21, 210, []uint32{21}, nil, nil)); len(got) != 0 {
		t.Fatalf("the terminal itself: %v", got)
	}
	agent := classify.Verdict{Tier: config.TierCritical, Agent: "Claude Code", Session: procinfo.Ancestor{PID: 25}}
	if got := pids(e.detachedRoots(agent, 20, 200, []uint32{20, 25, 22}, nil, nil)); !samePIDList(got, []uint32{20}) {
		t.Fatalf("agent: %v", got)
	}
}

func samePIDList(a, b []uint32) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
