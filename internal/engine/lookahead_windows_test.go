package engine

import (
	"os"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// The fake Ops are plain maps that tests change between decisions: each
// decision waits for its look ahead here (the service's don't).
func TestMain(m *testing.M) {
	lookAheadWaits = true
	// The tests' programs are made-up paths, not on this disk: when they
	// arrived can't be read, which counts as just now (admins.go,
	// classify's installed.go). Unless a test says otherwise (withBorn),
	// they were installed long ago, as the software they stand for was.
	longAgo := time.Now().Add(-3 * 365 * 24 * time.Hour)
	bornOf = func(string) time.Time { return longAgo }
	os.Exit(m.Run())
}

// The ancestry look an instant decision starts ahead of its verdict is only
// waited for by a verdict that asks for the chain. A decision that ends
// without asking (here: a signed service's read, left to the event log)
// returns at once, while the look is still under way; the look then ends on
// its own. (It used to hold every decision, and so the freeze, until the
// look was done: a single stealer's freeze came later than it had to.)
func TestInstantDecisionDoesNotWaitForTheLookAhead(t *testing.T) {
	lookAheadWaits = false
	defer func() { lookAheadWaits = true }()
	e, f := setup("balanced")
	e.cfg.InstantFreeze = true
	svc := `C:\Program Files\Backup\agent.exe`
	f.images[930] = svc
	f.sigs[svc] = provenance.Result{Signed: true, Valid: true, Signer: "Backup Software Ltd"}
	f.session0 = map[uint32]bool{930: true}
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	e.classifier.Ancestors = func(uint32) []procinfo.Ancestor {
		started <- struct{}{}
		<-release
		return nil
	}
	type answer struct {
		ok  bool
		why string
	}
	got := make(chan answer, 1)
	go func() {
		ok, why := e.DecideInstantOpWhy(930, desktopBait, detect.OpRead)
		got <- answer{ok, why}
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("the look ahead never started")
	}
	select {
	case a := <-got:
		if a.ok {
			t.Errorf("a signed service's read was frozen in the open: %s", a.why)
		}
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("the decision waited for the look ahead it never asked for")
	}
	close(release)
	done := make(chan struct{})
	go func() { e.lookAhead.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the look ahead didn't end once its lookup returned")
	}
}

// A look ahead that panics ends too (and is counted as ended).
func TestInstantLookAheadThatPanicsEnds(t *testing.T) {
	lookAheadWaits = false
	defer func() { lookAheadWaits = true }()
	e, f := setup("balanced")
	e.cfg.InstantFreeze = true
	svc := `C:\Program Files\Backup\agent.exe`
	f.images[931] = svc
	f.sigs[svc] = provenance.Result{Signed: true, Valid: true, Signer: "Backup Software Ltd"}
	f.session0 = map[uint32]bool{931: true}
	e.classifier.Ancestors = func(uint32) []procinfo.Ancestor { panic("lookup failed") }
	e.DecideInstantOpWhy(931, desktopBait, detect.OpRead)
	done := make(chan struct{})
	go func() { e.lookAhead.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a look ahead that panicked never ended")
	}
}
