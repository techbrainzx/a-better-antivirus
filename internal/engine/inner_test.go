package engine

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// innerEngine is an engine with the inner bait planted in the real
// Discord's login folder (see baits/inner.go), on this system.
func innerEngine(t *testing.T) (*Engine, *strikeOps, strikePaths, string) {
	t.Helper()
	p := strikePlaces()
	spec, ok := baits.ByID("inner-discord")
	if !ok {
		t.Skip("no inner bait here")
	}
	o := newStrikeOps()
	e := New(o, 1)
	cfg := config.Default()
	cfg.User = realUser()
	cfg.Experiments.DiscordInnerBait = true
	bait := filepath.Join(spec.Within(cfg.User), "000000-7.ldb")
	st := config.NewState()
	st.Baits["inner-discord"] = &config.BaitState{ID: "inner-discord", Name: spec.Name, Files: []config.BaitFile{{Path: bait, Audit: true, Created: true}}}
	e.Configure(cfg, st)
	o.images[stApp] = p.discord
	o.sigs[p.discord] = provenance.Result{Signed: true, Valid: true, Signer: p.discordSigner}
	o.images[stOther] = p.curl
	return e, o, p, bait
}

func (o *strikeOps) logged(s string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.ContainsFunc(o.logs, func(l string) bool { return strings.Contains(l, s) })
}

func (o *strikeOps) wasResumed(pid uint32) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Contains(o.resumed, pid)
}

func (o *strikeOps) alertCount() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.saved)
}

// Discord itself deleting the bait (its storage being reset) is
// housekeeping: no alert, nothing frozen, and noted for the health check,
// which plants it again.
func TestInnerDiscordDeletingIsQuiet(t *testing.T) {
	e, o, p, bait := innerEngine(t)
	if _, ok := e.IsBait(bait); !ok {
		t.Fatalf("%s isn't watched", bait)
	}
	e.HandleAccess(&detect.Access{PID: stApp, Image: p.discord, Path: bait, Op: detect.OpDelete, Time: time.Now()})
	if n := o.alertCount(); n != 0 {
		t.Fatalf("%d alert(s) for Discord's own delete", n)
	}
	if !o.logged("housekeeping") {
		t.Fatalf("not in the log: %v", o.logs)
	}
	if !e.InnerDeleted("inner-discord") {
		t.Fatal("the delete isn't on record for the health check")
	}
	if e.InnerDeleted("inner-discord") {
		t.Fatal("on record twice")
	}
	// Opened by Discord inside the instant guard's hold: let go at once.
	e.HandleFrozenOpen(&detect.Access{PID: stApp, Path: bait, Op: detect.OpRead, Time: time.Now()}, []uint32{stApp})
	if !o.wasResumed(stApp) || o.alertCount() != 0 {
		t.Fatalf("Discord held: resumed %v, %d alert(s)", o.resumed, o.alertCount())
	}
}

// A program that isn't Discord opening it is caught like at any bait:
// frozen inside its open, a critical alert.
func TestInnerUnknownProgramIsFrozen(t *testing.T) {
	e, o, _, bait := innerEngine(t)
	e.HandleFrozenOpen(&detect.Access{PID: stOther, Path: bait, Op: detect.OpRead, Time: time.Now()}, []uint32{stOther})
	a := caughtBy(o)
	if a == nil {
		t.Fatalf("not caught: %d alert(s), log %v", o.alertCount(), o.logs)
	}
	if o.wasResumed(stOther) {
		t.Fatal("let go")
	}
	if len(a.Baits) == 0 || a.Baits[0].ID != "inner-discord" {
		t.Fatalf("baits %+v", a.Baits)
	}
	if o.logged("housekeeping") {
		t.Fatal("taken for Discord")
	}
}

// Discord's program copied somewhere else (signed, but not where Discord
// installs: someone else's code beside it) isn't Discord at work.
func TestInnerDiscordCopyIsNotExcused(t *testing.T) {
	e, o, p, bait := innerEngine(t)
	copied := filepath.Join(filepath.Dir(p.curl), filepath.Base(p.discord))
	o.images[stOther] = copied
	o.sigs[copied] = provenance.Result{Signed: true, Valid: true, Signer: p.discordSigner}
	e.HandleFrozenOpen(&detect.Access{PID: stOther, Path: bait, Op: detect.OpRead, Time: time.Now()}, []uint32{stOther})
	if o.logged("housekeeping") {
		t.Fatalf("a copy of Discord in %s was taken for Discord", copied)
	}
	if o.alertCount() == 0 {
		t.Fatal("no alert")
	}
}
