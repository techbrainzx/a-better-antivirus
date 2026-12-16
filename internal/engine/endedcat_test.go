package engine

import (
	"runtime"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/trust"
)

// The final test phase on Fedora: `npm run` ran `cat` on a bait, which had
// ended before its read was judged in full, and ABA's record of process
// starts kept no command line for it (a start read late on a busy
// machine). "It's mine" remembered nothing ("cat runs scripts and ABA
// couldn't see which one"). Its command, as seen while it was held in its
// open, is the alert's now, and "It's mine" remembers that exact command.
func TestAnEndedCatKeepsItsCommandForItsMine(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux holds a reader in its open (fanotify)")
	}
	e, o, _, bait := quitEngine(t)
	const cat, pid = "/usr/bin/cat", 4000000101
	o.sigs[cat] = provenance.Result{Signed: true, Valid: true, Signer: "coreutils"}
	cmd := cat + " " + bait
	o.cmds = map[uint32]string{pid: cmd}
	o.created = map[uint32]int64{pid: 9101}
	o.images[pid] = cat
	node := procinfo.Ancestor{PID: 4000000100, Image: "/usr/bin/node", CreateTime: 9100}
	o.anyParent = []procinfo.Ancestor{node}
	e.NoteReader(pid) // (held in its open: seen)
	o.gone[pid] = true
	delete(o.images, pid)
	e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: bait, PID: pid, Image: cat, Created: 9101, Exited: true})
	as := o.alerts()
	if len(as) == 0 {
		t.Fatalf("no alert: %v", o.logs)
	}
	a := as[len(as)-1]
	if a.Process == nil || a.Process.CommandLine != cmd {
		t.Fatalf("the ended cat's command: %+v", a.Process)
	}
	rule, why := trust.Rule(a)
	if why != "" || rule.CommandLine != cmd {
		t.Fatalf("It's mine: rule %+v, %q", rule, why)
	}
	// Not seen in its open (and no record): asked again, as before.
	o.gone[pid+1] = true
	e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: bait, PID: pid + 1, Image: cat, Created: 9102, Exited: true})
	if as := o.alerts(); as[len(as)-1].Process.CommandLine != "" && as[len(as)-1].Process.PID == pid+1 {
		t.Fatalf("a cat never seen got a command: %+v", as[len(as)-1].Process)
	}
}
