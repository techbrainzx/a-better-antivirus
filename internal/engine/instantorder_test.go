package engine

// F5 of the PC test night (2026-12-10): the instant freeze of a program
// whose starter had exited took 356 ms instead of about 100, because the
// decision asked ABA's record of process starts what started it, and the
// record waits (up to 1.5 s) for Windows' next batch of reports. The
// order now: the decision never waits for the record; the opener is
// frozen; the whole chain is worked out after (handle). Runs on every
// system.

import (
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// slowRecord is a system whose record of process starts hasn't caught up:
// Lineage (the waiting look) blocks until release; LineageNow answers at
// once, saying more is on its way when late.
type slowRecord struct {
	*realOps
	release chan struct{}
	waited  atomic.Int32
	late    bool
}

func (s *slowRecord) Lineage(uint32, int64) []procinfo.Ancestor {
	s.waited.Add(1)
	<-s.release
	return nil
}

func (s *slowRecord) LineageNow(uint32, int64) ([]procinfo.Ancestor, bool) { return nil, s.late }

func slowRecordEngine(t *testing.T, late bool) (*Engine, *slowRecord, string) {
	t.Helper()
	ops := &slowRecord{realOps: newRealOps(), release: make(chan struct{}), late: late}
	t.Cleanup(func() { close(ops.release) })
	e := New(ops, 1)
	cfg := config.Default()
	cfg.User = realUser()
	st := config.NewState()
	bait := filepath.Join(realUser().Desktop, "passwords.txt")
	st.Baits["desktop-passwords"] = &config.BaitState{ID: "desktop-passwords", Name: "passwords.txt on the Desktop",
		Files: []config.BaitFile{{Path: bait, Audit: true}}}
	e.Configure(cfg, st)
	return e, ops, bait
}

// decideWithin runs the instant decision, failing if it takes longer than
// d (it would be waiting for the record).
func decideWithin(t *testing.T, e *Engine, pid uint32, bait string, d time.Duration) (bool, string) {
	t.Helper()
	type res struct {
		ok  bool
		why string
	}
	got := make(chan res, 1)
	start := time.Now()
	go func() {
		ok, why := e.DecideInstantOpWhy(pid, bait, detect.OpRead)
		got <- res{ok, why}
	}()
	select {
	case r := <-got:
		t.Logf("decided in %v: %v %s", time.Since(start), r.ok, r.why)
		return r.ok, r.why
	case <-time.After(d):
		t.Fatalf("the instant decision was still waiting after %v (for the record of process starts?)", d)
	}
	return false, ""
}

// lookDone waits for the decision's look ahead at what started the
// reader, failing if it's waiting for the record.
func lookDone(t *testing.T, e *Engine) {
	t.Helper()
	done := make(chan struct{})
	go func() { e.lookAhead.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("the look at what started it was still waiting for the record of process starts")
	}
}

// A program nobody vouches for, whose starter has exited, is frozen at
// once: nothing asks the record to wait first.
func TestInstantFreezeNeverWaitsForTheRecord(t *testing.T) {
	e, ops, bait := slowRecordEngine(t, true)
	const pid = 424301
	ops.images[pid] = downloaded()
	if ok, why := decideWithin(t, e, pid, bait, 500*time.Millisecond); !ok {
		t.Fatalf("not frozen: %s", why)
	}
	lookDone(t, e)
	if n := ops.waited.Load(); n != 0 {
		t.Fatalf("the decision asked the record to wait %d times", n)
	}
}

// A reader the quick look says isn't to be frozen, while the record was
// still catching up with what started it: held (frozen) while it does,
// and the event log's decision with the whole chain keeps or lets it go.
// The same reader with the record caught up is let through as before.
func TestInstantHoldsWhileTheRecordCatchesUp(t *testing.T) {
	reader := map[string]string{"windows": `C:\Windows\System32\notepad.exe`, "darwin": "/bin/cat"}[runtime.GOOS]
	if reader == "" {
		reader = "/usr/bin/cat"
	}
	for _, late := range []bool{true, false} {
		e, ops, bait := slowRecordEngine(t, late)
		const pid = 424302
		ops.images[pid] = reader
		ops.sigs[reader] = provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Corporation"} // (on macOS and Linux the system's own look judges it)
		ok, why := decideWithin(t, e, pid, bait, 500*time.Millisecond)
		if ok != late || strings.Contains(why, "held while") != late {
			t.Fatalf("late %v: freeze %v (%s)", late, ok, why)
		}
		lookDone(t, e)
		if n := ops.waited.Load(); n != 0 {
			t.Fatalf("the decision asked the record to wait %d times", n)
		}
	}
}
