package classify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Linux has no program signing that could vouch for a script runner, so a
// runner someone brought along into a folder of the person's is a program
// nobody vouches for, and one that runs a script from such a folder is
// judged by that script. Packaged runtimes running packaged programs keep
// their verdicts; so do runners typed at a terminal for code that isn't in
// a file. Coding agents and version managers are covered by
// agents_linux_test.go and TestLinuxOrigins.
func TestCarriedRunnerIsJudgedAsItsScript(t *testing.T) {
	const cache = "/home/u/.cache/x/"
	cases := []struct {
		name  string
		procs map[uint32]proc
		pid   uint32
		tier  config.Tier
		say   string
	}{
		{name: "a python copy in the cache running a script beside it, started in the background",
			procs: map[uint32]proc{30: {parent: 1, image: cache + "python3", args: []string{"python3", cache + "job.py"}}},
			pid:   30, tier: config.TierCritical, say: "/home/u/.cache/x"},
		{name: "a node copy running a relative script",
			procs: map[uint32]proc{30: {parent: 1, image: cache + "node", args: []string{"node", "job.js"}, cwd: cache}},
			pid:   30, tier: config.TierCritical, say: "/home/u/.cache/x"},
		{name: "the packaged python running a script from the cache",
			procs: map[uint32]proc{30: {parent: 1, image: "/usr/bin/python3.12", args: []string{"python3", cache + "job.py"}}},
			pid:   30, tier: config.TierCritical, say: cache + "job.py"},
		{name: "the packaged python running a packaged program",
			procs: map[uint32]proc{30: {parent: 1, image: "/usr/bin/python3.12", args: []string{"python3", "/usr/bin/duplicity", "full"}}},
			pid:   30, tier: config.TierInfo},
		{name: "the packaged python typed at a terminal for pip",
			procs: map[uint32]proc{30: {parent: 20, image: "/usr/bin/python3.12", args: []string{"python3", "-m", "pip", "install", "x"}, stdin: pts, tty: 34819}},
			pid:   30, tier: config.TierWarn},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			procs := session()
			for k, v := range tc.procs {
				procs[k] = v
			}
			world(t, procs)
			v, _ := verdict(tc.pid, procs[tc.pid].image)
			if v.Tier != tc.tier {
				t.Fatalf("tier %s, want %s: %q", v.Tier, tc.tier, v.Reasons)
			}
			if tc.say != "" && (len(v.Reasons) == 0 || !strings.Contains(strings.Join(v.Reasons, " "), tc.say)) {
				t.Fatalf("reasons %q don't name %q", v.Reasons, tc.say)
			}
		})
	}
}
