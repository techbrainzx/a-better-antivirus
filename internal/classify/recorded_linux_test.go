package classify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// A tool init or the session's service manager took over from a starter
// that has exited is judged by that starter, from ABA's record of process
// starts (recorded_unix.go). What the manager started itself, a command
// left running after its terminal closed, and what the record can't say
// for sure stay as before.
func TestLinuxStarterOnRecord(t *testing.T) {
	const game = "/home/u/Downloads/free-game"
	user := proc{parent: 1, image: "/usr/lib/systemd/systemd", args: []string{"systemd", "--user"}}
	byInit := proc{parent: 1, image: "/usr/bin/cat", args: []string{"cat", "x"}}
	byUser := proc{parent: 5, image: "/usr/bin/cat", args: []string{"cat", "x"}}
	cases := []struct {
		name   string
		procs  map[uint32]proc // added to session()
		record []procinfo.Ancestor
		tier   config.Tier
		reason string
		// starter: the starter that had exited the verdict is about
		// (Verdict.ExitedStarter), "" for none.
		starter string
		// unseen: the verdict says the starter quit before ABA could see it
		// (Verdict.UnseenStarter), with this short name.
		unseen string
	}{
		{name: "a downloaded program started cat and quit (init took it)",
			procs:  map[uint32]proc{32: byInit},
			record: []procinfo.Ancestor{{PID: 30, Image: game, Exited: true}},
			tier:   config.TierCritical, reason: game, starter: game},
		{name: "the same, the user's service manager took it",
			procs:  map[uint32]proc{5: user, 32: byUser},
			record: []procinfo.Ancestor{{PID: 31, Image: "/usr/bin/dash", Exited: true}, {PID: 30, Image: game, Exited: true}},
			tier:   config.TierCritical, reason: game, starter: game},
		{name: "its fork quit, the program runs on",
			procs:  map[uint32]proc{5: user, 32: byUser, 30: {parent: 20, image: game, args: []string{"./free-game"}, tty: 34819}},
			record: []procinfo.Ancestor{{PID: 31, Image: game, Exited: true}, {PID: 30, Image: game, CreateTime: 30}},
			tier:   config.TierCritical, reason: game},

		// Try 29 (2026-12-10): the starter quit within 3 ms, before ABA
		// could see which program it was; it had been named as the
		// systemd-executor it was forked from. Judged as one nobody vouches
		// for, by its short name only as a hint; never as what it ran
		// before, never past it.
		{name: "a starter that quit before ABA could see it",
			procs:  map[uint32]proc{5: user, 32: byUser},
			record: []procinfo.Ancestor{{PID: 500, Unseen: true, Comm: "updater5", Exited: true}, {PID: 5, Image: "/usr/lib/systemd/systemd", CreateTime: 5}},
			tier:   config.TierCritical, reason: `cat was started by a program that quit before ABA could see which it was (it called itself "updater5"`, unseen: "updater5"},
		{name: "the same, through a shell it started",
			procs:  map[uint32]proc{5: user, 32: byUser},
			record: []procinfo.Ancestor{{PID: 501, Image: "/usr/bin/dash", Exited: true}, {PID: 500, Unseen: true, Exited: true}},
			tier:   config.TierCritical, reason: "quit before ABA could see which it was: nobody vouches for it", unseen: "-"},
		{name: "the same, by init",
			procs:  map[uint32]proc{32: byInit},
			record: []procinfo.Ancestor{{PID: 500, Unseen: true, Comm: "systemd-executor", Exited: true}},
			tier:   config.TierCritical, reason: "a name any program can give itself", unseen: "systemd-executor"},
		// Fileless (test, 2026-12-10): a starter run from memory was said to be
		// "in a folder you can write to".
		{name: "a starter run from memory",
			procs:  map[uint32]proc{5: user, 32: byUser},
			record: []procinfo.Ancestor{{PID: 30, Image: "/memfd:updater5 (deleted)", Exited: true}},
			tier:   config.TierCritical, reason: "cat was started by a program running from memory, with no file on disk (updater5)", starter: "/memfd:updater5 (deleted)"},

		// As before.
		{name: "the service manager started it itself",
			procs:  map[uint32]proc{5: user, 32: byUser},
			record: []procinfo.Ancestor{{PID: 5, Image: "/usr/lib/systemd/systemd", CreateTime: 5}},
			tier:   config.TierWarn},
		{name: "nothing on record",
			procs: map[uint32]proc{32: byInit},
			tier:  config.TierWarn, reason: "in the background"},
		{name: "the record has no path for the starter",
			procs:  map[uint32]proc{32: byInit},
			record: []procinfo.Ancestor{{PID: 30, Image: "free-game", Exited: true}},
			tier:   config.TierWarn, reason: "in the background"},
		{name: "a command left running after its terminal's shell closed",
			procs:  map[uint32]proc{5: user, 32: byUser},
			record: []procinfo.Ancestor{{PID: 21, Image: "/usr/bin/bash", Exited: true}, {PID: 10, Image: "/usr/libexec/gnome-terminal-server", CreateTime: 10}},
			tier:   config.TierWarn},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			procs := session()
			for pid, p := range tc.procs {
				procs[pid] = p
			}
			world(t, procs)
			view.Recorded = func(pid uint32, ct int64) []procinfo.Ancestor {
				if pid == 32 && ct == 32 {
					return tc.record
				}
				return nil
			}
			v, _ := verdict(32, "/usr/bin/cat")
			if v.Tier != tc.tier || !strings.Contains(v.Reasons[0], tc.reason) {
				t.Fatalf("%s %q, want %s with %q", v.Tier, v.Reasons, tc.tier, tc.reason)
			}
			got := ""
			if v.ExitedStarter != nil {
				got = v.ExitedStarter.Image
			}
			if got != tc.starter {
				t.Fatalf("exited starter %q, want %q", got, tc.starter)
			}
			u := ""
			if v.UnseenStarter != nil {
				u = v.UnseenStarter.Comm
				if u == "" {
					u = "-"
				}
				if v.UnseenStarter.Reader != "cat" {
					t.Errorf("unseen starter's reader %q", v.UnseenStarter.Reader)
				}
			}
			if u != tc.unseen {
				t.Fatalf("unseen starter %q, want %q", u, tc.unseen)
			}
		})
	}
}

func TestEndedCodeOnRecordLinux(t *testing.T) {
	procs := func() map[uint32]proc {
		p := session()
		p[32] = proc{parent: 1, image: "/usr/bin/cat", args: []string{"cat", "x"}}
		return p
	}
	py := func(cmd string) procinfo.Ancestor {
		return procinfo.Ancestor{PID: 30, Image: "/usr/bin/python3", Exited: true, CmdLine: cmd}
	}
	typed := procinfo.Ancestor{PID: 20, Image: "/usr/bin/bash", CreateTime: 20}
	checkEnded(t, procs, "/usr/bin/cat", []endedCase{
		{name: "an ended script in Downloads, by its full path",
			record: []procinfo.Ancestor{py("python3 /home/u/Downloads/x/grab.py"), typed},
			tier:   config.TierCritical, reason: "/home/u/Downloads/x/grab.py (run by python3), a script nobody vouches for in a folder you can write to, and had finished before ABA looked"},
		{name: "an ended script given relative to its folder: no name, no guess",
			record: []procinfo.Ancestor{py("python3 grab.py"), typed},
			tier:   config.TierCritical, reason: "a script ABA can't name (run by python3"},
		{name: "a shell fed through a pipe by the typed one, both gone (echo … | base64 -d | sh)",
			record: []procinfo.Ancestor{{PID: 31, Image: "/usr/bin/sh", Exited: true, CmdLine: "sh"}, typed},
			tier:   config.TierCritical, reason: "sh running commands fed to it through its input"},
		// A script a package owns is judged as it would be running.
		{name: "a script a package owns, judged as it would be running",
			record: []procinfo.Ancestor{py("python3 /usr/bin/borg create /mnt/r::a /home/u"), typed},
			tier:   config.TierInfo, reason: "started by borg, a backup tool"},
		// As before.
		{name: "code on its command line is its starter's", record: []procinfo.Ancestor{{PID: 31, Image: "/usr/bin/sh", Exited: true, CmdLine: "sh -c 'cat x'"}, typed}},
		{name: "a command left running after its terminal's shell closed",
			record: []procinfo.Ancestor{{PID: 21, Image: "/usr/bin/bash", Exited: true, CmdLine: "bash"}, {PID: 10, Image: "/usr/libexec/gnome-terminal-server", CreateTime: 10}}},
	})
	t.Run("the reader itself, an ended node running a script in Downloads", func(t *testing.T) {
		checkGoneReader(t, session(), "/usr/bin/node", "node '/home/u/Downloads/cloud tool/grab.js'", config.TierCritical,
			"node ran /home/u/Downloads/cloud tool/grab.js, a script nobody vouches for")
	})
	t.Run("the reader itself, an ended node running a package's script, judged as it would be running", func(t *testing.T) {
		checkGoneReader(t, session(), "/usr/bin/node", "node /usr/lib/node_modules/npm/bin/npm-cli.js", config.TierInfo, "installed program")
	})
	t.Run("the reader itself, an ended node, nothing on record", func(t *testing.T) {
		checkGoneReader(t, session(), "/usr/bin/node", "", config.TierWarn, "had finished before ABA could see what started it")
	})
}
