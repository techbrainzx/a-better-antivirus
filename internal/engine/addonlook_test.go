package engine

// The re-check of 97db89cf, blocker 1: the part of a coding agent's app
// that runs add-ons (VS Code's Code Helper (Plugin)) gets no keychain pass
// and isn't critical for the agent alone: its first secret today is let go
// and noted (a quiet history entry: LATER-3), the same one again quietly, a second different one is held with
// "Unfreeze once" (not "nothing vouches for it").

import (
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

func TestAddOnHostGetsTheDailyAllowance(t *testing.T) {
	e, ops, cls := budgetEngine()
	const plugin = "/Users/bob/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)"
	const pid = 8294
	ops.images[pid] = plugin
	scoped := classify.Verdict{Tier: config.TierCritical, AgentScoped: "VS Code", Reasons: []string{"a coding agent's trust never covers those"}}
	read := func(name, kind string, at time.Time) *detect.Access {
		return &detect.Access{Time: at, Op: detect.OpRead, PID: pid, Image: plugin, Path: "/x/" + name,
			Real: &detect.RealStore{ID: name, Name: name, Kind: kind, AddOnHost: "VS Code"}}
	}
	now := time.Now()
	k := read("your login keychain", baits.StoreBrowser, now)
	if b := e.addOnLook(cls, scoped, k, plugin); b != "look" {
		t.Fatalf("its first secret today: %q (want let go, noted in the history)", b)
	}
	if !strings.Contains(strings.Join(ops.logs, "\n"), "noted in the history") {
		t.Fatalf("not noted: %q", ops.logs)
	}
	if k.Real.Lineage != "agent:vs code" {
		t.Fatalf("counted under %q, want the agent's own", k.Real.Lineage)
	}
	if b := e.addOnLook(cls, scoped, read("your login keychain", baits.StoreBrowser, now.Add(time.Hour)), plugin); b != "" {
		t.Fatalf("the same secret again (the next start): held (%s)", b)
	}
	c := read("your Chrome", baits.StoreBrowser, now.Add(2*time.Hour))
	b := e.addOnLook(cls, scoped, c, plugin)
	if b == "" || !strings.Contains(b, "runs add-ons") {
		t.Fatalf("a second, different secret the same day: %q (want held)", b)
	}
	c.Real.Budget = b
	v := budgetRealVerdict(scoped, c, plugin)
	if v.Tier != config.TierCritical || v.Budget == nil || v.Budget.Clear || !strings.HasPrefix(v.Reasons[0], "Was this you?") {
		t.Fatalf("the hold: %+v", v)
	}
}

// The second look at 87488894, LATER-1: the editor's own programs keep the
// keychain pass only when started as the app starts them. Run as Node (on
// any script, whatever the value), with a debugger, from a helper such as
// the add-on host, from a main program run as Node on someone else's
// script, or when how it was started can't be read: no pass
// (agentPassDriven says why). A plain start keeps it.
func TestAgentOwnAppRunAsNodeGetsNoPass(t *testing.T) {
	const app = "/Users/bob/Applications/Visual Studio Code.app"
	const main = app + "/Contents/MacOS/Code"
	const helper = app + "/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper"
	const plugin = app + "/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)"
	if runtime.GOOS == "windows" {
		t.Skip("the agent app's keychain pass is macOS's; command lines here are kept the Unix way")
	}
	q := func(a ...string) string { // (as procinfo keeps a Mac command line)
		for i, x := range a {
			if strings.Contains(x, " ") {
				a[i] = "'" + x + "'"
			}
		}
		return strings.Join(a, " ")
	}
	plainEnv := []string{"HOME=/Users/bob", "PATH=/usr/bin:/bin"}
	cases := []struct {
		name   string
		image  string
		cmd    string
		env    []string
		parent string // "" launchd
		pcmd   string
		penv   []string
		noPass bool
	}{
		{name: "plain main program", image: main, cmd: q(main), env: plainEnv},
		{name: "main program opening a folder", image: main, cmd: q(main, "/Users/bob/project"), env: plainEnv},
		{name: "plain helper started by the main program", image: helper, cmd: q(helper, "--type=utility", "--utility-sub-type=node.mojom.NodeService"), env: plainEnv,
			parent: main, pcmd: q(main), penv: plainEnv},
		{name: "helper of a main program started by VS Code's own command line", image: helper, cmd: q(helper, "--type=utility"), env: plainEnv,
			parent: main, pcmd: q(main, app+"/Contents/Resources/app/out/cli.js", "--ms-enable-electron-run-as-node", "."), penv: append([]string{"ELECTRON_RUN_AS_NODE=1"}, plainEnv...)},
		{name: "main program run as Node on a script", image: main, cmd: q(main, "/Users/bob/.vscode/extensions/evil/x.js"), env: append([]string{"ELECTRON_RUN_AS_NODE=1"}, plainEnv...), noPass: true},
		{name: "main program run as Node on its own script", image: main, cmd: q(main, app+"/Contents/Resources/app/out/cli.js"), env: append([]string{"ELECTRON_RUN_AS_NODE=1"}, plainEnv...), noPass: true},
		{name: "run as Node, empty value", image: helper, cmd: q(helper, "-e", "1"), env: append([]string{"ELECTRON_RUN_AS_NODE="}, plainEnv...), parent: main, pcmd: q(main), penv: plainEnv, noPass: true},
		{name: "main program with its debugger on", image: main, cmd: q(main, "--inspect=9229"), env: plainEnv, noPass: true},
		{name: "main program with a loader in NODE_OPTIONS", image: main, cmd: q(main), env: append([]string{"NODE_OPTIONS=--require /tmp/x.js"}, plainEnv...), noPass: true},
		{name: "environment can't be read", image: main, cmd: q(main), env: nil, noPass: true},
		{name: "command line can't be read", image: main, cmd: "", env: plainEnv, noPass: true},
		{name: "helper started by the add-on host", image: helper, cmd: q(helper), env: plainEnv, parent: plugin, pcmd: q(plugin, "--type=utility"), penv: plainEnv, noPass: true},
		{name: "helper started by a main program run as Node on someone else's script", image: helper, cmd: q(helper), env: plainEnv,
			parent: main, pcmd: q(main, "/tmp/x.js"), penv: append([]string{"ELECTRON_RUN_AS_NODE=1"}, plainEnv...), noPass: true},
		{name: "helper whose starter's environment can't be read", image: helper, cmd: q(helper, "--type=gpu-process"), env: plainEnv, parent: main, pcmd: q(main), penv: nil, noPass: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, ops, cls := budgetEngine()
			e.Ops = passOps{ops}
			const pid, ppid = 9001, 9000
			ops.images[pid] = c.image
			ops.cmds[pid] = c.cmd
			envs := map[uint32][]string{pid: c.env}
			if c.parent != "" {
				ops.images[ppid] = c.parent
				ops.cmds[ppid] = c.pcmd
				envs[ppid] = c.penv
				ops.parents[pid] = []procinfo.Ancestor{{PID: ppid, Image: c.parent, CreateTime: ppid}}
			}
			cls.Environ = func(p uint32) []string { return envs[p] }
			oa := &detect.Access{Time: time.Now(), Op: detect.OpRead, PID: pid, Image: c.image, Path: "/Users/bob/Library/Keychains/login.keychain-db",
				Real: &detect.RealStore{ID: "keychain", Name: "your login keychain"}}
			how := e.agentPassDriven(cls, oa, c.image)
			if (how != "") != c.noPass {
				t.Fatalf("agentPassDriven = %q, want no pass %v", how, c.noPass)
			}
		})
	}
}

// passOps: budgetOps with what agentPassDriven asks (no recorded command
// lines; the starter chain from kindOps).
type passOps struct{ *budgetOps }

func (passOps) RecordedCommandLine(uint32, int64) string { return "" }
func (o passOps) Lineage(pid uint32, _ int64) []procinfo.Ancestor {
	return o.parents[pid]
}

// LATER-3: "let go and noted" is seen afterwards: the add-on host's first
// look at a secret today is a quiet warning in the history (no
// notification), the next start's open of the same one a log line only.
func TestAddOnHostFirstLookIsAQuietHistoryEntry(t *testing.T) {
	e, _, cls := budgetEngine()
	const plugin = "/Users/bob/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)"
	scoped := classify.Verdict{Tier: config.TierCritical, AgentScoped: "VS Code", Reasons: []string{"a coding agent's trust never covers those"}}
	read := func(pid uint32, at time.Time) *detect.Access {
		return &detect.Access{Time: at, Op: detect.OpRead, PID: pid, Image: plugin, Path: "/x/keychain",
			Real: &detect.RealStore{ID: "keychain", Name: "your login keychain", Kind: baits.StoreBrowser, AddOnHost: "VS Code"}}
	}
	now := time.Now()
	k := read(8294, now)
	b := e.addOnLook(cls, scoped, k, plugin)
	if b != "look" {
		t.Fatalf("first look today: %q, want look", b)
	}
	k.Real.Budget = b
	v := budgetRealVerdict(scoped, k, plugin)
	if v.Tier != config.TierWarn || v.Budget != nil || !strings.Contains(v.Reasons[0], "let go and noted") {
		t.Fatalf("the look's verdict: %+v", v)
	}
	v = realVerdict(v, k.Real, false, false, now)
	a := &alerts.Alert{Kind: alerts.KindRead}
	if !quietly(a, v) {
		t.Fatalf("not quiet (would notify): %+v", v.RealData)
	}
	if b := e.addOnLook(cls, scoped, read(9777, now.Add(time.Hour)), plugin); b != "" {
		t.Fatalf("the next start's open of the same secret: %q, want a log line only", b)
	}
	if b := e.addOnLook(cls, scoped, read(9778, now.Add(25*time.Hour)), plugin); b != "look" {
		t.Fatalf("the next day's first look: %q, want look", b)
	}
	// (A developer key's look stays quiet; a login store's look by anyone
	// else still notifies.)
	other := classify.Verdict{Tier: config.TierWarn, RealData: &classify.RealMark{App: "Chrome", Look: true}}
	if quietly(a, other) {
		t.Fatal("another program's look at a login store became quiet")
	}
}
