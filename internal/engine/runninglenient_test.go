package engine

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// replacedOps is any fake system where the running program of some
// processes isn't the file at their name (RunningCoder says Replaced):
// whatever that file's signature, they're not vouched for.
type replacedOps struct {
	Ops
	replaced map[uint32]bool
}

func (r *replacedOps) RunningCode(pid uint32, image string, file func() provenance.Result) provenance.Result {
	if r.replaced[pid] {
		return provenance.Replaced()
	}
	return file()
}

func runningSays(e *Engine, pids ...uint32) {
	r := &replacedOps{Ops: e.Ops, replaced: map[uint32]bool{}}
	for _, p := range pids {
		r.replaced[p] = true
	}
	e.Ops = r
}

// The browser that owns a real store is left alone reading it, but not a
// process running other code than the browser's file at its name.
func TestRealReadOwnerMustBeTheRunningProgram(t *testing.T) {
	switch runtime.GOOS {
	case "darwin":
		t.Skip("macOS's classifier checks the real file's signature: Mac VM pass (runs under Wine)")
	case "linux":
		t.Skip("Linux takes the app's own program by its name (no signatures)")
	}
	e, ops, cfg := realEngine(t, true)
	_, spec := chromeStore(t)
	dirs := baits.OwnerDirs(spec, cfg.User)
	if len(dirs) == 0 || len(spec.OwnerExes) == 0 {
		t.Skip("no install folder known for Chrome here")
	}
	img := filepath.Join(dirs[0], spec.OwnerExes[0])
	const pid = 424404
	ops.images[pid] = img
	ops.sigs[img] = provenance.Result{Signed: true, Valid: true, Signer: "Google LLC"}
	if spec.Signer != "" {
		ops.sigs[img] = provenance.Result{Signed: true, Valid: true, Signer: spec.Signer}
	}
	runningSays(e, pid)
	e.HandleRealRead(chromeRead(t, pid, img))
	if len(ops.alerts()) == 0 {
		t.Fatalf("a program not running the browser's file was left alone as the browser; calls %v", ops.calls)
	}
}

// A security product is never judged for reading real data, but only the
// one actually running: not a process running other code than the signed
// file at its name.
func TestRealReadSecurityVendorMustBeTheRunningProgram(t *testing.T) {
	av, avSig := signedInstalled("Scanner")
	avSig.Signer = "ESET, spol. s r.o."
	installed(t, av)
	e, ops, _ := realEngine(t, true)
	const pid = 424405
	ops.images[pid] = av
	ops.sigs[av] = avSig
	runningSays(e, pid)
	e.HandleRealRead(chromeRead(t, pid, av))
	if len(ops.alerts()) == 0 {
		t.Fatalf("a program not running the security product's file was never judged; calls %v", ops.calls)
	}
}

// A browser that the warned reader started is let be on a second strike,
// but not a process running other code than the browser's file at its name.
func TestSecondStrikeBrowserMustBeTheRunningProgram(t *testing.T) {
	e, o, p := strikeEngine(t, "balanced")
	o.images[stApp] = p.browser
	o.sigs[p.browser] = provenance.Result{Signed: true, Valid: true, Signer: p.browserSigner}
	runningSays(e, stApp)
	contact(e, Contact{PID: stApp, Name: "api.telegram.org", Lookup: true})
	if caughtBy(o) == nil {
		t.Fatalf("a program not running the browser's file passed as the browser; log %v", o.logs)
	}
}

// honeyRunning is the honey fake with the system's account of what some
// processes run: not the file at their name.
type honeyRunning struct {
	*honeyOps
	replaced map[uint32]bool
}

func (h *honeyRunning) RunningCode(pid uint32, image string, file func() provenance.Result) provenance.Result {
	if h.replaced[pid] {
		return provenance.Replaced()
	}
	return file()
}

// A browser started by a program whose file at its name is signed, but
// which runs other code: "started by a program nobody vouches for", as for
// an unsigned one.
func TestHoneyStarterMustBeTheRunningProgram(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("a browser is told by its real file on Linux (classify's tests have it)")
	}
	e, o, p := honeyEngine(t)
	o.parents[hyBrowser] = []procinfo.Ancestor{{PID: hyThief, CreateTime: hyThief * 10, Image: p.curl}}
	o.sigs[p.curl] = provenance.Result{Signed: true, Valid: true, Signer: "Some Maker (ABCDE12345)"}
	e.Ops = &honeyRunning{honeyOps: o, replaced: map[uint32]bool{hyThief: true}}
	lookUp(e, hyBrowser, "vpn."+hyDomain)
	got := savedAlerts(o)
	if len(got) != 1 || got[0].Verdict.Honey == nil || !strings.HasPrefix(got[0].Verdict.Honey.Driver, "started:") {
		t.Fatalf("a starter running other code than its signed file vouched for the browser's lookup: %d alerts %v", len(got), o.logs)
	}
}

// The owner decision itself (on every system, the Mac's too): the browser's
// own program reading its store is let be, a process running other code
// than that signed file at its name is not.
func TestRealOwnerIsTheRunningProgram(t *testing.T) {
	e, ops, cfg := realEngine(t, true)
	_, spec := chromeStore(t)
	dirs := baits.OwnerDirs(spec, cfg.User)
	if len(dirs) == 0 || len(spec.OwnerExes) == 0 || spec.Signer == "" {
		t.Skip("no install folder or signer known for Chrome here")
	}
	img := filepath.Join(dirs[0], spec.OwnerExes[0])
	const pid = 424406
	ops.images[pid] = img
	ops.sigs[img] = provenance.Result{Signed: true, Valid: true, Signer: spec.Signer}
	a := chromeRead(t, pid, img)
	e.mu.Lock()
	cls := e.classifierLocked(e.accountKeyLocked(a.Real.ID, true))
	e.mu.Unlock()
	ref := e.realRef(a.Real, a.Path)
	if why := e.realOwner(cls, img, pid, ref); why == "" {
		t.Skip("the browser's own program isn't taken as its owner here (control)")
	}
	runningSays(e, pid)
	if why := e.realOwner(cls, img, pid, ref); why != "" && runtime.GOOS != "linux" {
		t.Fatalf("a process running other code than the browser's file is its owner: %q", why)
	}
}
