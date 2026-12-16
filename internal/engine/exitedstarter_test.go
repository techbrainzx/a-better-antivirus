package engine

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// starterOps answers what shownStarter asks (the rest of Ops is never
// called).
type starterOps struct {
	Ops
	running map[uint32]bool
	sigs    map[string]provenance.Result
}

func (o starterOps) CreateTime(pid uint32) int64 {
	if o.running[pid] {
		return 7
	}
	return 0
}
func (o starterOps) Verify(p string) provenance.Result { return o.sigs[p] }
func (o starterOps) IsSelf(string) bool                { return false }

// copyOps adds what starterCopies asks: copies of a file running, which
// are frozen (suspended) or not.
type copyOps struct {
	starterOps
	images    map[string][]uint32
	admin     map[uint32]bool
	suspended *[]uint32
	state     *config.State
}

func (o copyOps) RunningImage(p string) []uint32 { return o.images[p] }
func (o copyOps) UserSession(uint32) bool        { return true }
func (o copyOps) Elevated(pid uint32) bool       { return o.admin[pid] }
func (o copyOps) SuspendMore(root uint32, already []uint32) []uint32 {
	if hasPID(already, root) {
		return nil
	}
	*o.suspended = append(*o.suspended, root)
	return []uint32{root}
}
func (o copyOps) SuspendTreeSparing(root uint32, spare func(uint32, string) bool) []uint32 {
	if spare(root, "") {
		return nil
	}
	*o.suspended = append(*o.suspended, root)
	return []uint32{root}
}
func (o copyOps) UpdateState(fn func(*config.State) error) error { return fn(o.state) }

// Mac night 2026-12-10: an unsigned program in /tmp ran cat on a bait and
// quit, cat too, before ABA judged the read. The verdict is about the
// starter (found in the record of process starts): it's the program the
// alert is about, cat what it opened the bait with. Never when the reader
// still runs (it's what was frozen), never a program of the system's or
// one signed, never for a command typed at a terminal or a coding agent's.
// (Windows: TestExitedStarterIsTheCatch, through the whole engine.)
func TestShownStarter(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the Windows side: TestExitedStarterIsTheCatch")
	}
	tool := "/bin/cat"
	if runtime.GOOS == "linux" {
		tool = "/usr/bin/cat"
	}
	dir := t.TempDir()
	starter := filepath.Join(dir, "updater4")
	if err := os.WriteFile(starter, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	signedOne := filepath.Join(dir, "signed")
	os.WriteFile(signedOne, []byte("x"), 0o755)
	cls := &classify.Classifier{Env: classify.DefaultEnv()}
	ops := starterOps{running: map[uint32]bool{}, sigs: map[string]provenance.Result{signedOne: {Signed: true, Valid: true, Signer: "Maker"}}}
	e := &Engine{Ops: ops}
	rec := &procinfo.Ancestor{PID: 30, Image: starter, CreateTime: 1234}
	critical := classify.Verdict{Tier: config.TierCritical, ExitedStarter: rec,
		Reasons: []string{"cat was started by " + starter + ", a program with no valid signature (unsigned): what cat reads, that program gets", "signed by Apple Inc."}}
	oa := &detect.Access{PID: 32, Image: tool}

	s, sig := e.shownStarter(cls, critical, oa, tool, false, false, nil)
	if s == nil || s.Image != starter || s.PID != 30 || s.CreateTime != 1234 || !s.Exited || sig.Valid {
		t.Fatalf("all gone: %+v %+v", s, sig)
	}
	p := starterProcess(s, sig, tool, "sam")
	if p.Image != starter || p.Opener != tool || p.PID != 0 || !p.Exited || p.User != "sam" {
		t.Fatalf("the alert's program: %+v", p)
	}
	r := starterReasons(critical.Reasons, s, sig, tool)
	if len(r) != 3 || r[0] != critical.Reasons[0] || r[1] != "updater4: "+sig.String() || r[2] != "cat: signed by Apple Inc." {
		t.Fatalf("reasons %q", r)
	}
	if critical.Reasons[1] != "signed by Apple Inc." {
		t.Fatal("the verdict's own reasons were changed")
	}

	no := func(name string, v classify.Verdict, running bool) {
		t.Helper()
		ops.running[32] = running
		if s, _ := e.shownStarter(cls, v, oa, tool, false, false, nil); s != nil {
			t.Errorf("%s: %+v", name, s)
		}
		ops.running[32] = false
	}
	no("the reader still runs (frozen)", critical, true)
	with := func(f func(v *classify.Verdict)) classify.Verdict {
		v := critical
		f(&v)
		return v
	}
	no("no starter on record", with(func(v *classify.Verdict) { v.ExitedStarter = nil }), false)
	no("a warning", with(func(v *classify.Verdict) { v.Tier = config.TierWarn }), false)
	no("typed at a terminal", with(func(v *classify.Verdict) { v.Typed = true }), false)
	no("a coding agent", with(func(v *classify.Verdict) { v.Agent, v.NoStop = "Claude Code", true }), false)
	no("the system's own program", with(func(v *classify.Verdict) { v.ExitedStarter = &procinfo.Ancestor{PID: 30, Image: "/bin/sh"} }), false)
	no("a signed starter", with(func(v *classify.Verdict) { v.ExitedStarter = &procinfo.Ancestor{PID: 30, Image: signedOne} }), false)
	no("no path for it", with(func(v *classify.Verdict) { v.ExitedStarter = &procinfo.Ancestor{PID: 30, Image: "updater4"} }), false)
	no("the reader itself", with(func(v *classify.Verdict) { v.ExitedStarter = &procinfo.Ancestor{PID: 32, Image: tool} }), false)
	if s, _ := e.shownStarter(cls, critical, oa, tool, false, true, nil); s != nil {
		t.Errorf("ABA's safe test: %+v", s)
	}

	// Held: the reader, a system tool, still runs, frozen for the starter
	// (Linux's instant freeze holds cat in its open). The starter is the
	// catch: one that quit, by its file; one still running, by its number
	// and start time, while it's still that one.
	ops.running[32] = true
	held := []uint32{32}
	if s, _ := e.shownStarter(cls, critical, oa, tool, false, false, held); s == nil || s.Image != starter || !s.Exited {
		t.Errorf("held, starter quit: %+v", s)
	}
	live := with(func(v *classify.Verdict) {
		v.ExitedStarter, v.Starter = nil, &procinfo.Ancestor{PID: 30, Image: starter, CreateTime: 7}
	})
	ops.running[30] = true
	s, _ = e.shownStarter(cls, live, oa, tool, false, false, held)
	if s == nil || s.Exited || s.PID != 30 || s.CreateTime != 7 {
		t.Fatalf("held, starter running: %+v", s)
	}
	if hp := heldStarterProcess(s, sig, tool, "sam"); hp.PID != 30 || hp.Image != starter || hp.Opener != tool || !hp.OpenerFrozen || hp.Exited {
		t.Fatalf("the alert's program: %+v", hp)
	}
	if heldStarter(s, []uint32{32, 30}) != 30 || heldStarter(s, held) != 0 {
		t.Fatal("what Kill ends with the tool")
	}
	// The tool had exited and the program that started it runs on (test
	// beta.19: photo-sync.exe started findstr.exe on the bait and kept
	// running): that program, by its number, is the catch; one whose
	// number is someone else's now, by its file.
	ops.running[32] = false
	if s, _ := e.shownStarter(cls, live, oa, tool, true, false, nil); s == nil || s.Exited || s.PID != 30 || s.CreateTime != 7 {
		t.Errorf("the tool gone, the starter running: %+v", s)
	}
	ops.running[30] = false
	if s, _ := e.shownStarter(cls, live, oa, tool, true, false, nil); s == nil || !s.Exited {
		t.Errorf("the tool gone, the starter's number reused: %+v", s)
	}
	ops.running[30], ops.running[32] = true, true
	ops.running[30] = false // (its number someone else's: by its file only)
	if s, _ := e.shownStarter(cls, live, oa, tool, false, false, held); s == nil || !s.Exited {
		t.Errorf("held, starter's number reused: %+v", s)
	}
	ops.running[30] = true
	if s, _ := e.shownStarter(cls, live, oa, tool, false, false, nil); s != nil {
		t.Errorf("the tool running, not frozen: %+v", s)
	}
	if s, _ := e.shownStarter(cls, live, oa, starter, false, false, held); s != nil {
		t.Errorf("the reader isn't a system tool: %+v", s)
	}
	for name, f := range map[string]func(v *classify.Verdict){
		"typed at a terminal": func(v *classify.Verdict) { v.Typed = true },
		"a coding agent":      func(v *classify.Verdict) { v.Agent, v.NoStop = "Claude Code", true },
		"a signed starter":    func(v *classify.Verdict) { v.Starter = &procinfo.Ancestor{PID: 30, Image: signedOne, CreateTime: 7} },
		"the system's own":    func(v *classify.Verdict) { v.Starter = &procinfo.Ancestor{PID: 30, Image: "/bin/sh", CreateTime: 7} },
	} {
		v := live
		f(&v)
		if s, _ := e.shownStarter(cls, v, oa, tool, false, false, held); s != nil {
			t.Errorf("held, %s: %+v", name, s)
		}
	}
	ops.running[30], ops.running[32] = false, false
}

// Round 2: the caught program is a starter that had exited, but other
// copies of its file still run. On macOS and Linux too (Windows: a
// launcher's are frozen with the reader already), they're frozen with it,
// whoever runs them (one run as an administrator or root too: the catch is
// about the file), never one frozen for an alert of its own, and only when
// the protection level freezes. What's frozen and what's left running is
// counted, for the words.
func TestStarterCopiesAreFrozen(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the Windows side: TestExitedStarterCopiesAreFrozen")
	}
	dir := t.TempDir()
	starter := filepath.Join(dir, "updater4")
	if err := os.WriteFile(starter, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	// (Numbers no system gives a process: classify sees nothing of them
	// but their file.)
	const copy1, copy2, admin, other, already = 4000000001, 4000000002, 4000000003, 4000000004, 4000000005
	var suspended []uint32
	ops := copyOps{
		starterOps: starterOps{running: map[uint32]bool{copy1: true, copy2: true, admin: true, other: true, already: true}},
		images:     map[string][]uint32{starter: {copy1, copy2, admin, other, already}},
		admin:      map[uint32]bool{admin: true},
		suspended:  &suspended,
		state:      &config.State{Frozen: []config.FrozenProcess{{PID: other, CreateTime: 7, AlertID: "earlier"}}},
	}
	e := &Engine{Ops: ops}
	cls := &classify.Classifier{Env: classify.DefaultEnv()}

	c := e.starterCopies(cls, starter, false, nil, 0)
	if len(suspended) != 0 || c.frozen != 0 || c.left != 4 || len(c.more) != 0 {
		t.Fatalf("a level that doesn't freeze: %+v, suspended %v", c, suspended)
	}
	c = e.starterCopies(cls, starter, true, []uint32{already}, 0)
	if !hasPID(suspended, copy1) || !hasPID(suspended, copy2) || !hasPID(suspended, admin) || hasPID(suspended, other) || hasPID(suspended, already) {
		t.Fatalf("suspended %v", suspended)
	}
	// copy1, copy2, the administrator's frozen now and already frozen with
	// it: 4; nothing left running; the one frozen for an alert of its own
	// is neither.
	if c.frozen != 4 || c.left != 0 || len(c.more) != 3 || len(c.names) != 3 || !strings.Contains(c.names[0], "another copy of it still running") {
		t.Fatalf("%+v", c)
	}
}

// copiesRuleOps: realOps with programs running (RunningImage) and what the copies
// rule froze.
type copiesRuleOps struct {
	*realOps
	running map[string][]uint32
	froze   []uint32
}

func (o *copiesRuleOps) RunningImage(img string) []uint32 { return o.running[img] }
func (o *copiesRuleOps) SuspendTreeSparing(root uint32, spare func(uint32, string) bool) []uint32 {
	if spare(root, "") {
		return nil
	}
	o.froze = append(o.froze, root)
	return []uint32{root}
}

// The copies rule (every running copy of a caught file, whoever runs it)
// is only ever about a file of the caught program's own: unsigned, in your
// folders. A copy of a system program (a shell, PowerShell, fodhelper.exe),
// a signed program, or a protected one is never frozen by it, whatever
// path asked (a live catch, a quit starter or program, a held reader, a
// launcher, the elevation trick): checked in sameFileCopy itself.
func TestCopiesRuleNeverSystemOrSigned(t *testing.T) {
	o := &copiesRuleOps{realOps: newRealOps(), running: map[string][]uint32{}}
	e := New(o, 1)
	cfg := config.Default()
	cfg.User = realUser()
	e.Configure(cfg, config.NewState())
	dir := t.TempDir()
	own, signedApp := filepath.Join(dir, "stealer"), filepath.Join(dir, "installer")
	system := "/bin/sh"
	if runtime.GOOS == "windows" {
		own, signedApp, system = own+".exe", signedApp+".exe", `C:\Windows\System32\cmd.exe`
	}
	o.sigs[signedApp] = provenance.Result{Signed: true, Valid: true, Signer: "Contoso Ltd"}
	o.sigs[system] = provenance.Result{Signed: true, Valid: true, Signer: "the system"}
	o.running[own], o.running[signedApp], o.running[system] = []uint32{101, 102}, []uint32{201}, []uint32{301, 302}
	e.mu.Lock()
	cls := e.classifier
	e.mu.Unlock()
	for _, c := range []struct {
		img  string
		want int
	}{{own, 2}, {signedApp, 0}, {system, 0}} {
		o.froze = nil
		got := e.starterCopies(cls, c.img, true, nil, 0)
		if len(o.froze) != c.want || len(got.more) != c.want {
			t.Errorf("%s: froze %v (%d), want %d", c.img, o.froze, len(got.more), c.want)
		}
		for _, p := range o.running[c.img] {
			if e.sameFileCopy(cls, p, c.img) != (c.want > 0) {
				t.Errorf("%s: sameFileCopy(%d) = %v", c.img, p, !(c.want > 0))
			}
		}
	}
}
