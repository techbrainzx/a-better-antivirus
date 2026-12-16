package engine

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// goneHoneyOps: the program that went for a honey host (curl, nc) has ended
// by the time ABA looks; the record of process starts still knows it.
type goneHoneyOps struct {
	*honeyOps
	gone    map[uint32]bool
	started map[uint32]recorded
}

func (g *goneHoneyOps) CreateTime(pid uint32) int64 {
	if g.gone[pid] {
		return 0
	}
	return g.honeyOps.CreateTime(pid)
}
func (g *goneHoneyOps) ImagePath(pid uint32) (string, error) {
	if g.gone[pid] {
		return "", procinfo.ErrGone
	}
	return g.honeyOps.ImagePath(pid)
}
func (g *goneHoneyOps) StartOf(pid uint32, _ time.Time) (int64, string) {
	if r, ok := g.started[pid]; ok {
		return r.ct, r.image
	}
	return 0, ""
}
func (g *goneHoneyOps) Lineage(pid uint32, ct int64) []procinfo.Ancestor {
	if r, ok := g.started[pid]; ok && r.ct == ct {
		return r.by
	}
	return g.honeyOps.Lineage(pid, ct)
}
func (g *goneHoneyOps) RecordedCommandLine(pid uint32, ct int64) string {
	if r, ok := g.started[pid]; ok && r.ct == ct {
		return r.cmdline
	}
	return ""
}
func (g *goneHoneyOps) StartCommandLine(pid uint32, ct int64) string {
	return g.RecordedCommandLine(pid, ct)
}
func (g *goneHoneyOps) SuspendMore(root uint32, already []uint32) []uint32 {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.suspended = append(g.suspended, root)
	return []uint32{root}
}

// C3 of 2026-12-14 (Linux): a program in Downloads runs curl at a honey
// host; curl is over in milliseconds, before ABA looks at it. It's still
// judged, from the record of process starts, blamed on what started it,
// and that is frozen, as on the Mac. Before, the lookup was dropped (or, a moment later,
// curl was judged alone: only "suspicious", its starter left running).
func TestHoneyHostByAToolThatHasEnded(t *testing.T) {
	e, o, _ := honeyEngine(t)
	g := &goneHoneyOps{honeyOps: o, gone: map[uint32]bool{}, started: map[uint32]recorded{}}
	e.Ops = g
	u := realUser()
	// The system's own curl, run by a program from Downloads.
	tool, signer, app := "/usr/bin/curl", "package curl", filepath.Join(u.Downloads, "free-game", "launcher")
	switch runtime.GOOS {
	case "windows":
		tool, signer, app = `C:\Windows\System32\curl.exe`, "Microsoft Windows", app+".exe"
	case "darwin":
		signer = "Software Signing"
	}
	o.sigs[tool] = provenance.Result{Signed: true, Valid: true, Signer: signer}
	const pid, starter = 52201, 52200
	g.gone[pid] = true
	o.images[starter] = app
	g.started[pid] = recorded{ct: 777, image: tool, by: []procinfo.Ancestor{{PID: starter, Image: app, CreateTime: o.CreateTime(starter)}}}
	lookUp(e, pid, "nas."+hyDomain)
	var a = caughtBy(o.strikeOps)
	if a == nil {
		for _, x := range savedAlerts(o) {
			t.Logf("alert %s: %q", x.Tier, x.Verdict.Reasons)
		}
		t.Fatalf("not caught: %q", o.logs)
	}
	if a.Tier != config.TierCritical || a.Verdict.Honey == nil {
		t.Fatalf("tier %s, honey %+v", a.Tier, a.Verdict.Honey)
	}
	// Blamed on what started it, curl named as the program that went for
	// it, and what started it (still running) frozen.
	if a.Process == nil || a.Process.Image != app || a.Process.Opener != tool {
		t.Fatalf("process %+v", a.Process)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	froze := false
	for _, s := range o.suspended {
		froze = froze || s == starter
	}
	if !froze {
		t.Fatalf("what started it wasn't frozen: %v; actions %+v", o.suspended, a.Actions)
	}
	// Said plainly: what was frozen is what started it; curl had finished.
	said := ""
	for _, x := range a.Actions {
		if x.Action == config.ActionFreeze && x.OK {
			said = config.Action(x.Action).Done(x.Detail)
		}
	}
	if !strings.HasPrefix(said, "Froze what started it: "+filepath.Base(app)+" (pid ") || !strings.HasSuffix(said, "). "+filepath.Base(tool)+" had already finished.") {
		t.Fatalf("what ABA did reads: %q", said)
	}
}
