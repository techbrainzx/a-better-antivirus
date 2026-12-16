package classify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// A tool launchd took over from a starter that has exited is judged by
// that starter, from ABA's record of process starts (recorded_unix.go): a
// downloaded program that starts cat on a bait and quits at once is caught
// as if it still ran. What the system started itself, a command left
// running after its terminal closed, an installed app's helper, and what
// the record can't say for sure stay as before.
func TestDarwinStarterOnRecord(t *testing.T) {
	const game = dl + "FreeGame"
	cat := proc{parent: 1, image: "/bin/cat", args: []string{"cat", "x"}}
	cases := []struct {
		name   string
		procs  map[uint32]proc // added to session()
		record []procinfo.Ancestor
		tier   config.Tier
		reason string
		// starter: the starter that had exited the verdict is about
		// (Verdict.ExitedStarter), "" for none.
		starter string
	}{
		{name: "a downloaded program started cat and quit",
			procs:  map[uint32]proc{32: cat},
			record: []procinfo.Ancestor{{PID: 30, Image: game, Exited: true}},
			tier:   config.TierCritical, reason: game, starter: game},
		{name: "through a shell one-liner, both gone",
			procs:  map[uint32]proc{32: cat},
			record: []procinfo.Ancestor{{PID: 31, Image: "/bin/sh", Exited: true}, {PID: 30, Image: game, Exited: true}},
			tier:   config.TierCritical, reason: game, starter: game},
		{name: "its fork quit, the program runs on",
			procs:  map[uint32]proc{32: cat, 30: {parent: 1, image: game}},
			record: []procinfo.Ancestor{{PID: 31, Image: game, Exited: true}, {PID: 30, Image: game, CreateTime: 30}},
			tier:   config.TierCritical, reason: game},
		{name: "the record's starter, its PID someone else's now",
			procs:  map[uint32]proc{32: cat, 30: {parent: 1, image: "/Applications/Signed.app/Contents/MacOS/Signed"}},
			record: []procinfo.Ancestor{{PID: 30, Image: game, CreateTime: 999}},
			tier:   config.TierCritical, reason: game, starter: game},

		// As before.
		{name: "launchd started it itself",
			procs:  map[uint32]proc{32: cat},
			record: []procinfo.Ancestor{{PID: 1, Image: "/sbin/launchd", CreateTime: 1}},
			tier:   config.TierWarn, reason: "in the background"},
		{name: "nothing on record",
			procs: map[uint32]proc{32: cat},
			tier:  config.TierWarn, reason: "in the background"},
		{name: "the record has no path for the starter",
			procs:  map[uint32]proc{32: cat},
			record: []procinfo.Ancestor{{PID: 30, Image: "FreeGame", Exited: true}},
			tier:   config.TierWarn, reason: "in the background"},
		{name: "a command left running after its terminal's shell closed",
			procs:  map[uint32]proc{32: cat},
			record: []procinfo.Ancestor{{PID: 21, Image: "/bin/zsh", Exited: true}, {PID: 10, Image: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", CreateTime: 10}},
			tier:   config.TierWarn},
		{name: "a signed app's helper, the app since quit",
			procs:  map[uint32]proc{32: cat},
			record: []procinfo.Ancestor{{PID: 80, Image: "/Applications/Signed.app/Contents/MacOS/Signed", Exited: true}},
			tier:   config.TierWarn, reason: "started by Signed"},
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
			v, _ := verdict(32, "/bin/cat")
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
		})
	}
}

// Mac night 2026-12-10: an unsigned program in /tmp started
// `sh -c 'sleep 1; cat <bait>'` and quit at once; cat and its shell were
// both done before ABA heard of the read. The shell's last word on its
// parent was launchd (macOS's /bin/sh starts bash again, after its starter
// had quit), so the chain ended at "started in the background (by bash)": a
// warning. The record still knows the shell by when it started.
func TestDarwinStarterOnRecordAllGone(t *testing.T) {
	const starter = "/private/tmp/t/updater"
	procs := session()
	procs[32] = proc{parent: 31, image: "/bin/cat", args: []string{"cat", "/Users/a/Documents/Passwords.txt"}}
	procs[31] = proc{parent: 1, image: "/bin/bash", args: []string{"/bin/sh", "-c", `sleep 1; cat "$0" > /dev/null`, "x"}}
	world(t, procs)
	view.Started = func(uint32) int64 { return 0 } // cat and the shell have exited
	asked := 0
	view.Recorded = func(pid uint32, ct int64) []procinfo.Ancestor {
		if pid == 31 && ct == 31 {
			asked++
			return []procinfo.Ancestor{{PID: 30, Image: starter, Exited: true, CreateTime: 29}}
		}
		return nil
	}
	v, _ := verdict(32, "/bin/cat")
	if v.Tier != config.TierWarn || asked != 0 {
		t.Fatalf("without a start time for the shell: %s %q (record asked %d times)", v.Tier, v.Reasons, asked)
	}
	view.Began = func(pid uint32) int64 { return int64(pid) } // as the watcher reported them
	traceCache = map[uint32]traced{}
	v, _ = verdict(32, "/bin/cat")
	if v.Tier != config.TierCritical || !strings.Contains(v.Reasons[0], starter) {
		t.Fatalf("%s %q, want critical naming %s", v.Tier, v.Reasons, starter)
	}
	// What the alert is about once the engine sees cat is gone too
	// (exited-starter): the starter, as the record has it.
	if s := v.ExitedStarter; s == nil || s.PID != 30 || s.Image != starter || s.CreateTime != 29 || !s.Exited {
		t.Fatalf("exited starter %+v", v.ExitedStarter)
	}
}

func TestEndedCodeOnRecordDarwin(t *testing.T) {
	procs := func() map[uint32]proc {
		p := session()
		p[32] = proc{parent: 1, image: "/bin/cat", args: []string{"cat", "x"}}
		return p
	}
	py := func(cmd string) procinfo.Ancestor {
		return procinfo.Ancestor{PID: 30, Image: "/usr/bin/python3", Exited: true, CmdLine: cmd}
	}
	typed := procinfo.Ancestor{PID: 20, Image: "/bin/zsh", CreateTime: 20}
	checkEnded(t, procs, "/bin/cat", []endedCase{
		{name: "an ended script in Downloads, by its full path",
			record: []procinfo.Ancestor{py("python3 " + dl + "x/grab.py"), typed},
			tier:   config.TierCritical, reason: dl + "x/grab.py (run by python3), a script nobody vouches for in a folder you can write to, and had finished before ABA looked"},
		{name: "an ended script given relative to its folder: no name, no guess",
			record: []procinfo.Ancestor{py("python3 grab.py"), typed},
			tier:   config.TierCritical, reason: "a script ABA can't name (run by python3"},
		{name: "a shell fed through a pipe by the typed one, both gone (echo … | base64 -d | sh)",
			record: []procinfo.Ancestor{{PID: 31, Image: "/bin/sh", Exited: true, CmdLine: "sh"}, typed},
			tier:   config.TierCritical, reason: "sh running commands fed to it through its input"},
		// As before.
		{name: "code on its command line is its starter's", record: []procinfo.Ancestor{{PID: 31, Image: "/bin/sh", Exited: true, CmdLine: "sh -c 'cat x'"}, typed}},
		{name: "a command left running after its terminal's shell closed",
			record: []procinfo.Ancestor{{PID: 21, Image: "/bin/zsh", Exited: true, CmdLine: "-zsh"}, {PID: 10, Image: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", CreateTime: 10}}},
	})
	t.Run("the reader itself, an ended node running a script in Downloads", func(t *testing.T) {
		checkGoneReader(t, session(), "/usr/local/bin/node", "node '"+dl+"cloud tool/grab.js'", config.TierCritical,
			"node ran "+dl+"cloud tool/grab.js, a script")
	})
}
