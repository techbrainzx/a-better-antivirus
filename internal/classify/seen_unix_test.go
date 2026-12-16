//go:build darwin || linux

package classify

import (
	"runtime"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Round 2 of the exited starter: a reader that had exited by the time the
// engine judged it (Classifier.Exited) is judged by what was seen of it
// while it ran, never by whatever program has its number now. Taken for
// the reader, an innocent program given the number would be judged (and
// frozen) in its place.
func TestExitedReaderIsJudgedByWhatWasSeen(t *testing.T) {
	game := "/Users/a/Downloads/FreeGame"
	if runtime.GOOS == "linux" {
		game = "/home/a/Downloads/FreeGame"
	}
	procs := map[uint32]proc{
		1:  {image: "/sbin/launchd"},
		30: {parent: 1, image: game},
		31: {parent: 30, image: "/bin/sh", args: []string{"sh", "-c", "cat ~/x"}},
		32: {parent: 31, image: "/bin/cat", args: []string{"cat", "x"}},
	}
	world(t, procs)
	Remember(32) // the moment it opened the bait
	// cat exits; its number goes to another cat, started by the system.
	procs[32] = proc{parent: 1, image: "/bin/cat", args: []string{"cat", "/etc/hosts"}}
	started := view.Started
	view.Started = func(pid uint32) int64 {
		if pid == 32 {
			return 999
		}
		return started(pid)
	}
	gone := &Classifier{Exited: 32}
	v := gone.Final("/bin/cat", 32, Bait{ID: "x"}, view.Verify("/bin/cat"))
	if v.Tier != config.TierCritical || len(v.Reasons) == 0 || !strings.Contains(v.Reasons[0], game) {
		t.Fatalf("the reader that ran: %+v", v)
	}
	if s, _ := ScriptBehindTool(32, "/bin/cat", true); s != "" {
		t.Fatalf("a script behind it, from the other cat's chain: %q", s)
	}
	// What has its number now is another program: judged by itself, it's
	// nothing to do with the game. (What the engine must never take for
	// the reader.)
	now := (&Classifier{}).Final("/bin/cat", 32, Bait{ID: "x"}, view.Verify("/bin/cat"))
	if now.Tier == config.TierCritical && len(now.Reasons) > 0 && strings.Contains(now.Reasons[0], game) {
		t.Fatalf("the cat running now is judged as the one that ran: %+v", now)
	}
	// Nothing seen of it, and its number someone else's: ABA can't tell
	// which program it was (never the other one's chain).
	traceCache = map[uint32]traced{}
	v = gone.Final("/bin/cat", 32, Bait{ID: "x"}, view.Verify("/bin/cat"))
	if v.Tier == config.TierCritical || len(v.Reasons) == 0 || !strings.Contains(v.Reasons[0], "couldn't see") {
		t.Fatalf("nothing seen of it: %+v", v)
	}
	if _, ok := traceCache[32]; ok {
		t.Fatal("the other program's chain was traced under the reader's number")
	}
}
