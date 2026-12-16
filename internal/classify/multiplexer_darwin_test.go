package classify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// A shell in a tmux or screen session is typed into only where a person
// started the session: a background job may start one detached and type
// into it with send-keys (see heldtty_unix.go).
func TestMultiplexerSessions(t *testing.T) {
	const tmux = "/Applications/Signed/bin/tmux" // (signed in this made-up world)
	inSession := map[uint32]proc{
		50: {parent: 1, image: tmux, args: []string{"tmux"}}, // the server, taken over by launchd
		51: {parent: 50, image: "/bin/zsh", args: []string{"-zsh"}, stdin: "/dev/ttys010", tty: 0x1000000a},
		52: {parent: 51, image: "/bin/cat", args: []string{"cat", "x"}, stdin: "/dev/ttys010", tty: 0x1000000a},
	}
	cases := []struct {
		name   string
		procs  map[uint32]proc
		record []procinfo.Ancestor // what started the server (50)
		typed  bool
	}{
		{name: "tmux typed at a terminal, attached",
			procs:  map[uint32]proc{48: {parent: 20, image: tmux, args: []string{"tmux"}, stdin: tty, tty: 0x10000003}},
			record: []procinfo.Ancestor{{PID: 49, Image: tmux, Exited: true}, {PID: 48, Image: tmux, CreateTime: 48}},
			typed:  true},
		{name: "tmux new -d typed, attached since",
			record: []procinfo.Ancestor{{PID: 49, Image: tmux, Exited: true}, {PID: 48, Image: tmux, Exited: true}, {PID: 20, Image: "/bin/zsh", CreateTime: 20}},
			typed:  true},
		{name: "started detached by a launch agent's script, fed with send-keys",
			procs:  map[uint32]proc{47: {parent: 1, image: "/bin/bash", args: []string{"bash", "/Users/a/Library/Scripts/job.sh"}}},
			record: []procinfo.Ancestor{{PID: 49, Image: tmux, Exited: true}, {PID: 48, Image: tmux, Exited: true}, {PID: 47, Image: "/bin/bash", CreateTime: 47}}},
		{name: "started detached by a job that has ended",
			record: []procinfo.Ancestor{{PID: 49, Image: tmux, Exited: true}, {PID: 48, Image: tmux, Exited: true}, {PID: 47, Image: "/bin/bash", Exited: true}}},
		{name: "a server ABA didn't see start"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			procs := session()
			for pid, p := range inSession {
				procs[pid] = p
			}
			for pid, p := range tc.procs {
				procs[pid] = p
			}
			world(t, procs)
			view.Recorded = func(pid uint32, ct int64) []procinfo.Ancestor {
				if pid == 50 && ct == 50 {
					return tc.record
				}
				return nil
			}
			v, sweeps := verdict(52, "/bin/cat")
			typed := strings.Contains(v.Reasons[0], "run from a terminal")
			if typed != tc.typed || sweeps != tc.typed || v.Tier == config.TierInfo {
				t.Fatalf("%s sweeps=%v %q, want typed=%v", v.Tier, sweeps, v.Reasons, tc.typed)
			}
		})
	}
	t.Run("screen typed at a terminal, attached", func(t *testing.T) {
		procs := session()
		procs[60] = proc{parent: 20, image: "/Applications/Signed/bin/screen", args: []string{"screen"}, stdin: tty, tty: 0x10000003}
		procs[61] = proc{parent: 60, image: "/Applications/Signed/bin/screen", args: []string{"screen"}}
		procs[62] = proc{parent: 61, image: "/bin/zsh", args: []string{"-zsh"}, stdin: "/dev/ttys011", tty: 0x1000000b}
		procs[63] = proc{parent: 62, image: "/bin/cat", args: []string{"cat", "x"}, stdin: "/dev/ttys011", tty: 0x1000000b}
		world(t, procs)
		if v, sweeps := verdict(63, "/bin/cat"); !sweeps || !strings.Contains(v.Reasons[0], "run from a terminal") {
			t.Fatalf("%s sweeps=%v %q, want typed", v.Tier, sweeps, v.Reasons)
		}
	})
}
