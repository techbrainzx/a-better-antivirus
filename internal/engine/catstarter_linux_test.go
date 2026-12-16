package engine

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/trust"
)

// Final test phase, Fedora re-check: cat run by a script of the person's own
// (a typed ./peek.sh, a make target, a user timer's nightly.sh) was asked
// again at every run after "It's mine", because the alert named no starter
// and the rule remembered only cat's command. The alert now carries the
// script as it is now, and It's mine keeps it.
func TestAScriptsCatCarriesItsScript(t *testing.T) {
	_, o, own, _ := quitEngine(t)
	cat := "/usr/bin/cat"
	o.hashes = map[string]string{own: "45D5AC34"}
	o.cmds = map[uint32]string{}
	o.parents = map[uint32][]procinfo.Ancestor{}
	e := New(o, 1)
	cfg := config.Default()
	cfg.User, cfg.RealDataGuard, cfg.InstantFreeze = realUser(), false, false
	st := config.NewState()
	b := filepath.Join(realUser().Documents, "electrum.txt")
	st.Baits["electrum"] = &config.BaitState{ID: "electrum", Name: "electrum", Files: []config.BaitFile{{Path: b, Audit: true}}}
	e.Configure(cfg, st)
	pid := uint32(4593)
	o.gone[pid] = false
	o.images[pid] = cat
	o.cmds[pid] = cat + " " + b
	o.parents[pid] = []procinfo.Ancestor{{PID: 77, Image: own, CreateTime: 770}}
	o.images[77] = own
	o.cmds[77] = "/bin/bash ./peek.sh"
	e.NoteReader(pid)
	o.gone[pid] = true
	delete(o.images, pid)
	e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: b, PID: pid, Image: cat, Created: int64(pid) * 10, Exited: true})
	as := o.alerts()
	if len(as) != 1 {
		t.Fatalf("%d alerts: %s", len(as), alertWords(as))
	}
	a := as[0]
	if a.Process.Starter != own || a.Process.StarterSHA256 != "45d5ac34" || a.Process.CommandLine == "" {
		t.Fatalf("what It's mine needs (the script that ran cat): %+v", a.Process)
	}
	rule, why := trust.Rule(a)
	if why != "" || rule.Starter != own || rule.StarterSHA256 != "45d5ac34" || rule.CommandLine == "" {
		t.Fatalf("It's mine: %+v %q", rule, why)
	}
}
