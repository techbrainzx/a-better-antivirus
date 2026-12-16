package engine

import (
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// goneAtFreeze: the reader is still running when ABA looks, and has ended
// by the time ABA freezes it.
type goneAtFreeze struct {
	*quitOps
	pid uint32
}

func (g *goneAtFreeze) SuspendTree(root uint32) ([]uint32, error) {
	if root == g.pid {
		g.gone[root] = true
		delete(g.images, root)
		return nil, nil
	}
	return g.quitOps.SuspendTree(root)
}

// A copy tool that ends just as ABA freezes it (test 2026-12-14: a trusted
// tar's last reads) is judged from then on as one that had ended: by what
// was seen of it while it ran, here its command, not by its number, which
// says nothing any more. Before, it kept being judged as running, and a
// trusted backup lost its rule that way.
func TestReaderGoneAtItsFreezeIsJudgedAsEnded(t *testing.T) {
	_, o, own, bait := quitEngine(t)
	tool := "/usr/bin/rsync"
	if runtime.GOOS == "windows" {
		tool = `C:\Windows\System32\Robocopy.exe`
	}
	o.sigs[tool] = provenance.Result{Signed: true, Valid: true, Signer: "Software Signing"}
	const pid = 6101
	cmd := tool + " -a " + filepath.Dir(bait) + " /tmp/elsewhere"
	o.cmds = map[uint32]string{pid: cmd, 77: own}
	o.created = map[uint32]int64{pid: 61010}
	o.parents = map[uint32][]procinfo.Ancestor{pid: {{PID: 77, Image: own, CreateTime: 770}}}
	o.images[pid], o.images[77] = tool, own
	g := &goneAtFreeze{quitOps: o, pid: pid}
	e := New(g, 1)
	cfg := config.Default()
	cfg.User, cfg.RealDataGuard, cfg.InstantFreeze = realUser(), false, false
	for _, tier := range []config.Tier{config.TierCritical, config.TierWarn} {
		cfg.Responses[tier] = []config.Action{config.ActionFreeze} // (whatever its tier: frozen)
	}
	st := config.NewState()
	st.Baits["documents-passwords"] = &config.BaitState{ID: "documents-passwords", Name: "password list in Documents", Files: []config.BaitFile{{Path: bait, Audit: true}}}
	e.Configure(cfg, st)
	e.NoteReader(pid) // (seen opening the bait while it ran)
	e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: bait, PID: pid, Image: tool, Created: 61010})
	as := o.alerts()
	if len(as) != 1 {
		t.Fatalf("%d alerts: %s; logs %q", len(as), alertWords(as), o.logs)
	}
	if !g.gone[pid] {
		t.Fatalf("never frozen (tier %s); logs %q", as[0].Tier, o.logs)
	}
	if p := as[0].Process; p == nil || p.CommandLine != cmd {
		t.Fatalf("judged as still running, by a number that says nothing now: %+v", p)
	}
}
