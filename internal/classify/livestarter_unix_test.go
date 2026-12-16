//go:build linux || darwin

package classify

import (
	"runtime"
	"testing"
)

// A program nobody vouches for, still running, that started a system tool
// on a bait: the verdict names it (Verdict.Starter: its number and start
// time), for the engine to make it the catch while the tool is held frozen.
// A script it runs, or the tool itself, is never named this way.
func TestLiveStarterNamed(t *testing.T) {
	game, cat := "/home/u/Downloads/free-game", "/usr/bin/cat"
	if runtime.GOOS == "darwin" {
		game, cat = "/Users/a/Downloads/FreeGame", "/bin/cat"
	}
	procs := session()
	procs[30] = proc{parent: 20, image: game, args: []string{"./free-game"}, tty: 34819}
	procs[32] = proc{parent: 30, image: cat, args: []string{"cat", "x"}}
	world(t, procs)
	v, _ := verdict(32, cat)
	if s := v.Starter; v.Tier != "critical" || s == nil || s.PID != 30 || s.Image != game || s.CreateTime == 0 || s.Exited || v.ExitedStarter != nil {
		t.Fatalf("%s %q starter %+v", v.Tier, v.Reasons, v.Starter)
	}
	// The program itself reading: no starter.
	if v, _ := verdict(30, game); v.Starter != nil {
		t.Fatalf("the reader named its own starter: %+v", v.Starter)
	}
}
