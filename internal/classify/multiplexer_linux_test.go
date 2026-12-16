package classify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// A shell in a tmux or screen session is typed into only where a person
// started the session: a background job (a timer, cron) may start one
// detached and type into it with send-keys (see heldtty_unix.go).
func TestMultiplexerSessions(t *testing.T) {
	const tmux = "/usr/bin/tmux"
	inSession := map[uint32]proc{
		9:  {parent: 1, image: "/usr/lib/systemd/systemd", args: []string{"/usr/lib/systemd/systemd", "--user"}},
		50: {parent: 9, image: tmux, args: []string{"tmux"}}, // the server, taken over by the session's manager
		51: {parent: 50, image: "/usr/bin/bash", args: []string{"-bash"}, stdin: "/dev/pts/10", tty: 34826},
		52: {parent: 51, image: "/usr/bin/cat", args: []string{"cat", "x"}, stdin: "/dev/pts/10", tty: 34826},
	}
	cases := []struct {
		name   string
		procs  map[uint32]proc
		record []procinfo.Ancestor // what started the server (50)
		typed  bool
	}{
		{name: "tmux typed at a terminal, attached",
			procs:  map[uint32]proc{48: {parent: 20, image: tmux, args: []string{"tmux"}, stdin: pts, tty: 34819}},
			record: []procinfo.Ancestor{{PID: 49, Image: tmux, Exited: true}, {PID: 48, Image: tmux, CreateTime: 48}},
			typed:  true},
		{name: "tmux new -d typed, attached since",
			record: []procinfo.Ancestor{{PID: 49, Image: tmux, Exited: true}, {PID: 48, Image: tmux, Exited: true}, {PID: 20, Image: "/usr/bin/bash", CreateTime: 20}},
			typed:  true},
		{name: "started detached by a crontab line, fed with send-keys",
			procs: map[uint32]proc{
				46: {parent: 1, image: "/usr/sbin/cron", args: []string{"cron"}},
				47: {parent: 46, image: "/usr/bin/dash", args: []string{"sh", "-c", "tmux new -d -s x; tmux send-keys -t x 'cat x' Enter"}}},
			record: []procinfo.Ancestor{{PID: 49, Image: tmux, Exited: true}, {PID: 48, Image: tmux, Exited: true}, {PID: 47, Image: "/usr/bin/dash", CreateTime: 47}}},
		{name: "started detached by a job that has ended",
			record: []procinfo.Ancestor{{PID: 49, Image: tmux, Exited: true}, {PID: 48, Image: tmux, Exited: true}, {PID: 47, Image: "/usr/bin/bash", Exited: true}}},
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
			v, sweeps := verdict(52, "/usr/bin/cat")
			typed := strings.Contains(v.Reasons[0], "run from a terminal")
			if typed != tc.typed || sweeps != tc.typed || v.Tier == config.TierInfo {
				t.Fatalf("%s sweeps=%v %q, want typed=%v", v.Tier, sweeps, v.Reasons, tc.typed)
			}
			if where, ok := (&Classifier{}).TypedWindow(51, procs[51].image); ok != tc.typed {
				t.Fatalf("typed window %v (%q), want %v", ok, where, tc.typed)
			}
		})
	}
	t.Run("screen typed at a terminal, attached", func(t *testing.T) {
		procs := session()
		procs[60] = proc{parent: 20, image: "/usr/bin/screen", args: []string{"screen"}, stdin: pts, tty: 34819}
		procs[61] = proc{parent: 60, image: "/usr/bin/screen", args: []string{"SCREEN"}}
		procs[62] = proc{parent: 61, image: "/usr/bin/bash", args: []string{"bash"}, stdin: "/dev/pts/11", tty: 34827}
		procs[63] = proc{parent: 62, image: "/usr/bin/cat", args: []string{"cat", "x"}, stdin: "/dev/pts/11", tty: 34827}
		world(t, procs)
		if v, sweeps := verdict(63, "/usr/bin/cat"); !sweeps || !strings.Contains(v.Reasons[0], "run from a terminal") {
			t.Fatalf("%s sweeps=%v %q, want typed", v.Tier, sweeps, v.Reasons)
		}
	})
}
