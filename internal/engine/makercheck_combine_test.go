package engine

import (
	"runtime"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// combine-e (a): an app installed just for you is asked about only when
// candidate 4's maker check verifies who made what it runs. These run the
// per-user app's reads with a maker the check doesn't verify, and expect
// no per-user-app question: the app is judged as itself (held by the
// third kind, as a stranger is).

// swappedAsk is askOps where the running code of some processes isn't the
// file at their name (RunningCoder: the system's own account says so),
// whatever that file's signature.
type swappedAsk struct {
	*askOps
	replaced map[uint32]bool
}

func (s *swappedAsk) RunningCode(pid uint32, image string, file func() provenance.Result) provenance.Result {
	if s.replaced[pid] {
		return provenance.Replaced()
	}
	return file()
}

// fourKinds runs four kinds of keys through app (started by sys), 5 s apart.
func fourKinds(t *testing.T, e *Engine, ops *realOps, o *askOps, app, sys procinfo.Ancestor) {
	t.Helper()
	ds := devStores(t)
	t0 := time.Now()
	for k, r := range []struct{ tool, kind string }{{"ssh", "ssh"}, {"aws", "aws"}, {"docker", "docker"}, {"kubectl", "kube"}} {
		pid := uint32(9600 + k)
		img := sysTool(ops, r.tool)
		ops.images[pid] = img
		o.cmd[pid] = img + " x"
		startedBy(ops, pid, app, sys)
		e.HandleRealRead(devRead(ds[r.kind], pid, img, t0.Add(time.Duration(k)*5*time.Second)))
	}
}

// A certificate anyone can make, named like a real maker's: candidate 4's
// check gives no maker (on macOS: provenance's judgeSignature for a
// certificate Apple didn't issue, its TestRequirementFor; on Windows: a
// chain Windows doesn't trust). No question, judged as itself.
func TestASelfMadeCertificateEarnsNoPerUserAppQuestion(t *testing.T) {
	app, _, sys := userApp(t, "Visual Studio Code")
	self := provenance.Result{Signed: true, Error: "signed with a certificate Apple didn't issue"}
	if runtime.GOOS == "windows" {
		self = provenance.Result{Signed: true, Signer: "Microsoft Corporation", Error: "the certificate chain isn't trusted"}
	}
	e, ops, o := askEngine(t)
	systemInit(ops, sys)
	ops.sigs[app.Image] = self
	ops.images[app.PID] = app.Image
	fourKinds(t, e, ops, o, app, sys)
	noQuestion(t, ops, "self-made certificate")
	if !ops.frozen(app.PID) {
		t.Errorf("an app nothing verifies read four kinds and isn't held: %s", alertWords(ops.alerts()))
	}
}

// The file at the app's name is the real, signed app, but what runs is
// other code (swapped after it started): judged by what runs, no question.
func TestAPerUserAppSwappedAfterStartIsJudgedByWhatRuns(t *testing.T) {
	app, sig, sys := userApp(t, "Visual Studio Code")
	e, ops, o := askEngine(t)
	systemInit(ops, sys)
	ops.sigs[app.Image] = sig
	ops.images[app.PID] = app.Image
	e.Ops = &swappedAsk{askOps: o, replaced: map[uint32]bool{app.PID: true}}
	fourKinds(t, e, ops, o, app, sys)
	noQuestion(t, ops, "swapped after start")
	if !ops.frozen(app.PID) {
		t.Errorf("an app running other code than its file read four kinds and isn't held: %s", alertWords(ops.alerts()))
	}
	// The same app, not swapped: its question (the honest side).
	e, ops, o = askEngine(t)
	systemInit(ops, sys)
	ops.sigs[app.Image] = sig
	ops.images[app.PID] = app.Image
	e.Ops = &swappedAsk{askOps: o, replaced: map[uint32]bool{}}
	fourKinds(t, e, ops, o, app, sys)
	askedAbout(t, ops, askUserApp, "the real app")
}
