package classify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// A signed script runner someone brought along (a Developer ID copy of
// python or node sitting in a folder of the person's) running a script from
// a folder of the person's is judged by that script: macOS judges a script
// runner by its script, wherever the runner sits, so the runner's signature
// never vouches for what it runs. Runtimes inside an app's own signed
// bundle and installed ones running installed programs keep their verdicts;
// version managers, tools typed at a terminal and coding agents are judged
// by rules this doesn't touch (agents_darwin_test.go, TestDarwinOrigins).
func TestCarriedRunnerIsJudgedAsItsScript(t *testing.T) {
	const (
		home  = "/Users/a/"
		cache = home + "Library/Caches/Signed/"
	)
	cases := []struct {
		name  string
		procs map[uint32]proc
		pid   uint32
		tier  config.Tier
		say   string
	}{
		{name: "a signed python copy in Caches running a script beside it, started in the background",
			procs: map[uint32]proc{30: {parent: 1, image: cache + "python3", args: []string{"python3", cache + "job.py"}}},
			pid:   30, tier: config.TierCritical, say: cache + "job.py"},
		{name: "a signed node copy running a relative script",
			procs: map[uint32]proc{30: {parent: 1, image: cache + "node", args: []string{"node", "job.js"}, cwd: cache}},
			pid:   30, tier: config.TierCritical, say: cache + "job.js"},
		{name: "a signed java copy running a jar from Caches",
			procs: map[uint32]proc{30: {parent: 1, image: cache + "bin/java", args: []string{"java", "-jar", cache + "job.jar"}}},
			pid:   30, tier: config.TierCritical, say: cache + "job.jar"},
		{name: "a runtime inside a signed app, run by the app",
			procs: map[uint32]proc{
				40: {parent: 1, image: "/Applications/Signed Game.app/Contents/MacOS/Signed Game"},
				41: {parent: 40, image: "/Applications/Signed Game.app/Contents/Resources/python/bin/python3",
					args: []string{"python3", "/Applications/Signed Game.app/Contents/Resources/main.py"}}},
			pid: 41, tier: config.TierInfo},
		{name: "an installed python running a packaged program",
			procs: map[uint32]proc{30: {parent: 1, image: "/usr/bin/python3", args: []string{"python3", "/usr/libexec/x.py"}}},
			pid:   30, tier: config.TierInfo},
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
