package classify

import (
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// A faked parent.
//
// Any program may name another process it can open as the parent of one
// it starts: Windows then lists that one as the parent everywhere (the
// running processes, Task Manager). Malware does it to look started by
// you: its bundled Python or Java "double-clicked from Explorer", a
// command shell "opened in Windows Terminal". ABA's record of process
// starts keeps what really made each start (see netrec's origin.go), and
// the engine's chain goes by it (procinfo.Ancestor.Claimed marks where a
// parent was named instead). So every rule already judges by the real
// starter; this one says the trick itself is the catch, when the program
// that did it is one nobody vouches for: no valid signature, outside the
// folders only an administrator can write to. A signed program that does
// it for its own reasons (a browser's or an installer's launcher) is
// judged as itself, by the rest; Windows' own services that start a
// program for whoever asked (the administrator prompt, Run as different
// user, WMI) aren't counted as faking it at all.

// byFakedParent is the verdict for a reader started, at some point up its
// chain, by a program nobody vouches for that named another program as
// the parent. ok false: none was.
func (c *Classifier) byFakedParent(name string, pid uint32, sigNote string) (Verdict, bool) {
	if pid == 0 || c.Ancestors == nil || c.Verify == nil {
		return Verdict{}, false
	}
	below := name
	for i, a := range c.Ancestors(pid) {
		if i >= ancestorWalk || a.Image == "" || !strings.Contains(a.Image, `\`) {
			return Verdict{}, false
		}
		if a.Claimed == "" {
			below = strings.ToLower(filepath.Base(a.Image))
			continue
		}
		sig := c.Verify(a.Image)
		if sig.Valid || sig.NotItsDoing() || c.Env.locate(a.Image, a.PID) != locUserWritable {
			return Verdict{}, false // (judged as itself: see above)
		}
		what := "an unsigned program"
		if sig.Signed {
			what = "a program whose signature doesn't check out"
		}
		claimed := a.Claimed
		if strings.Contains(claimed, `\`) {
			claimed = filepath.Base(claimed)
		}
		by := filepath.Base(a.Image)
		if a.Exited {
			by += ", which has exited"
		}
		return Verdict{Tier: config.TierCritical, Evasion: true, FakedParent: claimed, FakedBy: filepath.Base(a.Image), Reasons: []string{
			below + " was started by " + by + ", " + what + " in " + userFolder(a.Image) + " (" + shortDir(a.Image) + "), which made it look as if " +
				claimed + " had started it: a trick to hide who is behind it",
			sigNote, filepath.Base(a.Image) + ": " + sig.String()}}, true
	}
	return Verdict{}, false
}
