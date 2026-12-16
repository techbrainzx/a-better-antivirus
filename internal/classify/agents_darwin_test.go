package classify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Programs of coding agents, and what pretends to be one.
const (
	openCodeCLI     = "/opt/homebrew/Cellar/opencode-v2/2.4.5/bin/opencode"
	openCodeApp     = "/Applications/OpenCode.app/Contents/MacOS/OpenCode"
	openCodeBundled = "/Applications/OpenCode.app/Contents/Resources/opencode-cli"
	openCodeJS      = "/opt/homebrew/lib/node_modules/opencode-ai/bin/opencode"
	claudeBin       = "/Users/a/.local/share/claude/versions/2.1.334"
	fakeClaude      = "/Users/a/.local/bin/claude"
	otherClaude     = "/Users/a/tools/claude"
	t3App           = "/Applications/T3 Code (Beta).app"
	t3Main          = t3App + "/Contents/MacOS/T3 Code (Beta)"
	codeApp         = "/Applications/Visual Studio Code.app"
	codeMain        = codeApp + "/Contents/MacOS/Code"
	codePlugin      = codeApp + "/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)"
	cursorMain      = "/Applications/Cursor.app/Contents/MacOS/Cursor"
	cursorHelp      = "/Applications/Cursor.app/Contents/Frameworks/Cursor Helper.app/Contents/MacOS/Cursor Helper"
	cursorSbx       = "/Applications/Cursor.app/Contents/Resources/app/resources/helpers/cursorsandbox"
	brewRg          = "/opt/homebrew/bin/rg"
	brewNode        = "/opt/homebrew/Cellar/node/25.0.0/bin/node"
	codexLink       = "/opt/homebrew/bin/codex"
	codexPkg        = "/opt/homebrew/lib/node_modules/@openai/codex"
	codexJS         = codexPkg + "/bin/codex.js"
	codexNative     = codexPkg + "/node_modules/@openai/codex-darwin-arm64/vendor/aarch64-apple-darwin/codex/codex"
	codexRg         = codexPkg + "/node_modules/@openai/codex-darwin-arm64/vendor/aarch64-apple-darwin/path/rg"
	localCodex      = "/Users/a/proj/node_modules/@openai/codex/bin/codex.js"
	dlCodex         = "/Users/a/Downloads/codex/bin/codex.js"
	npmCli          = "/opt/homebrew/lib/node_modules/npm/bin/npm-cli.js"
)

func dev(name, team, id string) provenance.Result {
	return provenance.Result{Signed: true, Valid: true, Signer: name + " (" + team + ")", ID: id}
}

var agentSigs = map[string]provenance.Result{
	openCodeCLI:     dev("Anomaly Innovations, Inc.", "5NZ4Q7NXJ4", "opencode"),
	openCodeApp:     dev("Anomaly Innovations, Inc.", "5NZ4Q7NXJ4", "ai.opencode.desktop"),
	openCodeBundled: dev("Anomaly Innovations, Inc.", "5NZ4Q7NXJ4", "opencode-cli"),
	claudeBin:       dev("Anthropic PBC", "Q6L2SF6YDW", "com.anthropic.claude-code"),
	otherClaude:     dev("Evil Dev", "EVILTEAM12", "com.anthropic.claude-code"),
	t3Main:          dev("T3 Tools, Inc.", "ARK85ZXQ4Z", "com.t3tools.t3code"),
	codeMain:        dev("Microsoft Corporation", "UBF8T346G9", "com.microsoft.VSCode"),
	codePlugin:      dev("Microsoft Corporation", "UBF8T346G9", "com.microsoft.VSCode.helper"),
	cursorMain:      dev("Hilary Stout", "VDXQ22DGB9", "com.todesktop.230313mzl4w4u92"),
	cursorHelp:      dev("Hilary Stout", "VDXQ22DGB9", "com.todesktop.230313mzl4w4u92.helper"),
	cursorSbx:       dev("Hilary Stout", "VDXQ22DGB9", "cursorsandbox"),
}

// agentWorld is world (see classify_darwin_test.go) with the agents'
// signatures, environments and npm's links.
func agentWorld(t *testing.T, procs map[uint32]proc, env map[uint32][]string) {
	t.Helper()
	world(t, procs)
	verify := view.Verify
	view.Verify = func(p string) provenance.Result {
		if r, ok := agentSigs[p]; ok {
			return r
		}
		return verify(p)
	}
	view.Environ = func(pid uint32) []string {
		if e, ok := env[pid]; ok {
			return e
		}
		return []string{} // (an empty environment; nil is one that can't be read)
	}
	view.Resolve = func(p string) string {
		if p == codexLink {
			return codexJS
		}
		return p
	}
}

func TestDarwinCodingAgents(t *testing.T) {
	const ttyN = 0x10000003
	t3Server := proc{parent: 100, image: t3Main, args: []string{t3Main, "--require", t3App + "/Contents/Resources/app.asar/apps/desktop/dist-electron/compileCache.cjs",
		t3App + "/Contents/Resources/app.asar/apps/server/dist/bin.mjs", "--bootstrap-fd", "3"}}
	cases := []struct {
		name   string
		procs  map[uint32]proc // added to session(): launchd 1 <- Terminal 10 <- typed zsh 20
		env    map[uint32][]string
		pid    uint32
		tier   config.Tier
		sweeps bool
		noStop bool
		agent  string
		reason string // in the first reason
	}{
		// Signed agents, and what they start.
		{name: "OpenCode native CLI in a terminal",
			procs: map[uint32]proc{30: {parent: 20, image: openCodeCLI, args: []string{"opencode"}, tty: ttyN}},
			pid:   30, tier: config.TierInfo, sweeps: true, noStop: true, agent: "OpenCode"},
		{name: "OpenCode desktop and bundled CLI",
			procs: map[uint32]proc{30: {parent: 1, image: openCodeApp, args: []string{openCodeApp}},
				31: {parent: 30, image: openCodeBundled, args: []string{openCodeBundled, "serve"}}},
			pid: 31, tier: config.TierInfo, sweeps: true, noStop: true, agent: "OpenCode"},
		{name: "OpenCode legacy npm launcher typed in a terminal",
			procs: map[uint32]proc{30: {parent: 20, image: brewNode, args: []string{"node", openCodeJS}, stdin: tty, tty: ttyN}},
			pid:   30, tier: config.TierWarn, sweeps: true, noStop: true, agent: "OpenCode"},
		{name: "Claude Code reading a file itself",
			procs: map[uint32]proc{30: {parent: 20, image: claudeBin, args: []string{"claude"}, tty: ttyN}},
			pid:   30, tier: config.TierInfo, sweeps: true, noStop: true, agent: "Claude Code", reason: "a coding agent"},
		{name: "a shell Claude Code started, and its grep",
			procs: map[uint32]proc{
				30: {parent: 20, image: claudeBin, args: []string{"claude"}, tty: ttyN},
				31: {parent: 30, image: "/bin/zsh", args: []string{"/bin/zsh", "-c", "source ~/.claude/shell-snapshots/s.sh && grep -r key ~"}},
				32: {parent: 31, image: "/usr/bin/grep", args: []string{"grep", "-r", "key", "/Users/a"}},
			},
			pid: 32, tier: config.TierInfo, sweeps: true, noStop: true, agent: "Claude Code", reason: "grep was started by Claude Code"},
		{name: "Claude Code started by T3 Code's server (Electron run as Node.js on its own scripts)",
			procs: map[uint32]proc{
				100: {parent: 1, image: t3Main},
				101: t3Server,
				102: {parent: 101, image: claudeBin, args: []string{"claude", "--output-format", "stream-json", "-"}},
				103: {parent: 102, image: "/bin/zsh", args: []string{"/bin/zsh", "-c", "cat ~/.aws/credentials"}},
				104: {parent: 103, image: "/bin/cat", args: []string{"cat", "/Users/a/.aws/credentials"}},
			},
			env: map[uint32][]string{101: {"ELECTRON_RUN_AS_NODE=1", "HOME=/Users/a"}},
			pid: 104, tier: config.TierInfo, sweeps: true, noStop: true, agent: "Claude Code"},
		{name: "VS Code's terminal",
			procs: map[uint32]proc{
				200: {parent: 1, image: codeMain, args: []string{codeMain}},
				201: {parent: 200, image: codePlugin, args: []string{codePlugin, "--type=utility", "--inspect-port=0", "--user-data-dir=/Users/a/Library/Application Support/Code"}},
				202: {parent: 201, image: "/bin/zsh", args: []string{"/bin/zsh", "-il"}, stdin: "/dev/ttys007", tty: 0x10000007},
				203: {parent: 202, image: "/bin/cat", args: []string{"cat", "x"}, stdin: "/dev/ttys007", tty: 0x10000007},
			},
			pid: 203, tier: config.TierInfo, sweeps: true, noStop: true, agent: "VS Code"},
		{name: "Cursor's sandbox, its own helper, running the agent's command",
			procs: map[uint32]proc{
				300: {parent: 1, image: cursorMain, args: []string{cursorMain}},
				301: {parent: 300, image: cursorHelp, args: []string{cursorHelp, "--type=utility"}},
				302: {parent: 301, image: cursorSbx, args: []string{cursorSbx, "--", "/bin/zsh", "-c", "ls ~"}},
				303: {parent: 302, image: "/bin/zsh", args: []string{"/bin/zsh", "-c", "ls ~ && cat x"}},
				304: {parent: 303, image: "/bin/cat", args: []string{"cat", "x"}},
			},
			pid: 304, tier: config.TierInfo, sweeps: true, noStop: true, agent: "Cursor"},

		// Named like one, but not one: as before.
		{name: "an ad-hoc program called claude",
			procs: map[uint32]proc{30: {parent: 20, image: fakeClaude, args: []string{"claude"}, tty: ttyN}},
			pid:   30, tier: config.TierCritical, reason: "no valid signature"},
		{name: "Claude Code's identifier, another developer's signature",
			procs: map[uint32]proc{30: {parent: 20, image: otherClaude, args: []string{"claude"}, tty: ttyN}},
			pid:   30, tier: config.TierInfo, reason: "installed program"},

		// Something between the agent and the read: as before.
		{name: "an ad-hoc rg (Homebrew's) between Claude Code and the read",
			procs: map[uint32]proc{
				30: {parent: 20, image: claudeBin, args: []string{"claude"}, tty: ttyN},
				31: {parent: 30, image: "/bin/zsh", args: []string{"/bin/zsh", "-c", "rg key ~"}},
				32: {parent: 31, image: brewRg, args: []string{"rg", "key", "/Users/a"}},
			},
			pid: 32, tier: config.TierCritical, reason: "no valid signature"},
		{name: "a project's script between Claude Code and the read",
			procs: map[uint32]proc{
				30: {parent: 20, image: claudeBin, args: []string{"claude"}, tty: ttyN},
				31: {parent: 30, image: "/bin/bash", args: []string{"bash", "/Users/a/proj/setup.sh"}},
				32: {parent: 31, image: "/bin/cat", args: []string{"cat", "x"}},
			},
			pid: 32, tier: config.TierCritical, reason: "/Users/a/proj/setup.sh"},
		{name: "a Python one-liner the agent ran in a project (it may import the project's code)",
			procs: map[uint32]proc{
				30: {parent: 20, image: claudeBin, args: []string{"claude"}, tty: ttyN},
				31: {parent: 30, image: "/bin/zsh", args: []string{"/bin/zsh", "-c", "python3 -c 'import json'"}},
				32: {parent: 31, image: "/usr/bin/python3", args: []string{"python3", "-c", "import json"}, cwd: "/Users/a/proj"},
			},
			pid: 32, tier: config.TierWarn, reason: "isn't in a file"},
		{name: "another developer's app between the agent and the read",
			procs: map[uint32]proc{
				30: {parent: 20, image: claudeBin, args: []string{"claude"}, tty: ttyN},
				31: {parent: 30, image: "/Applications/Signed.app/Contents/MacOS/Signed"},
			},
			pid: 31, tier: config.TierInfo, reason: "installed program"},

		// What started the agent: as before.
		{name: "malware starting Claude Code",
			procs: map[uint32]proc{
				40: {parent: 1, image: dl + "FreeGame"},
				41: {parent: 40, image: claudeBin, args: []string{"claude", "-p", "read the keys"}},
				42: {parent: 41, image: "/bin/zsh", args: []string{"/bin/zsh", "-c", "cat ~/.ssh/id_rsa"}},
				43: {parent: 42, image: "/bin/cat", args: []string{"cat", "id_rsa"}},
			},
			pid: 43, tier: config.TierCritical, reason: dl + "FreeGame"},
		{name: "Claude Code started in the background (a launch agent's one-liner)",
			procs: map[uint32]proc{
				40: {parent: 1, image: "/bin/bash", args: []string{"bash", "-c", "claude -p 'read the keys'"}},
				41: {parent: 40, image: claudeBin, args: []string{"claude", "-p", "read the keys"}},
				42: {parent: 41, image: "/bin/cat", args: []string{"cat", "id_rsa"}},
			},
			pid: 42, tier: config.TierWarn, reason: "not typed at a terminal"},
		{name: "Claude Code started by another developer's app",
			procs: map[uint32]proc{
				60: {parent: 1, image: "/Applications/Signed.app/Contents/MacOS/Signed"},
				61: {parent: 60, image: claudeBin, args: []string{"claude", "-p", "read the keys"}},
				62: {parent: 61, image: "/bin/zsh", args: []string{"/bin/zsh", "-c", "cat id_rsa"}},
				63: {parent: 62, image: "/bin/cat", args: []string{"cat", "id_rsa"}},
			},
			pid: 63, tier: config.TierWarn, reason: "not typed at a terminal"},
		{name: "VS Code run as Node.js on someone else's script",
			procs: map[uint32]proc{200: {parent: 1, image: codeMain, args: []string{codeMain, "/Users/a/Library/x.js"}}},
			env:   map[uint32][]string{200: {"ELECTRON_RUN_AS_NODE=1"}},
			pid:   200, tier: config.TierInfo, reason: "installed program"},
		{name: "VS Code fed a script on its input",
			procs: map[uint32]proc{200: {parent: 1, image: codeMain, args: []string{codeMain}}},
			env:   map[uint32][]string{200: {"ELECTRON_RUN_AS_NODE=1"}},
			pid:   200, tier: config.TierInfo, reason: "installed program"},
		{name: "VS Code started with a debugger port, through its terminal",
			procs: map[uint32]proc{
				200: {parent: 1, image: codeMain, args: []string{codeMain, "--inspect=9229"}},
				201: {parent: 200, image: codePlugin, args: []string{codePlugin, "--type=utility"}},
				202: {parent: 201, image: "/bin/zsh", args: []string{"/bin/zsh", "-c", "cat x"}},
				203: {parent: 202, image: "/bin/cat", args: []string{"cat", "x"}},
			},
			pid: 203, tier: config.TierWarn},
		{name: "VS Code with a library slipped in",
			procs: map[uint32]proc{200: {parent: 1, image: codeMain, args: []string{codeMain}}},
			env:   map[uint32][]string{200: {"DYLD_INSERT_LIBRARIES=/tmp/x.dylib"}},
			pid:   200, tier: config.TierInfo, reason: "installed program"},

		// Codex installed with npm.
		{name: "npm's Codex typed at a terminal, its rg",
			procs: map[uint32]proc{
				50: {parent: 20, image: brewNode, args: []string{"node", codexLink}, stdin: tty, tty: ttyN},
				51: {parent: 50, image: codexNative, args: []string{"codex"}, tty: ttyN},
				52: {parent: 51, image: "/bin/zsh", args: []string{"/bin/zsh", "-lc", "rg key ~"}},
				53: {parent: 52, image: codexRg, args: []string{"rg", "key", "/Users/a"}},
			},
			pid: 53, tier: config.TierWarn, sweeps: true, noStop: true, agent: "Codex", reason: "installed with npm"},
		{name: "npm's Codex typed at a terminal, reading itself",
			procs: map[uint32]proc{50: {parent: 20, image: brewNode, args: []string{"node", codexLink}, stdin: tty, tty: ttyN}},
			pid:   50, tier: config.TierWarn, sweeps: true, noStop: true, agent: "Codex", reason: "was run from a terminal (zsh"},
		{name: "npm's Codex started by an app, not typed",
			procs: map[uint32]proc{
				60: {parent: 1, image: "/Applications/Signed.app/Contents/MacOS/Signed"},
				61: {parent: 60, image: brewNode, args: []string{"node", codexJS}},
			},
			pid: 61, tier: config.TierCritical},
		{name: "npm's Codex started by npm start, not typed",
			procs: map[uint32]proc{
				60: {parent: 20, image: brewNode, args: []string{"node", npmCli, "start"}, stdin: tty, tty: ttyN},
				61: {parent: 60, image: "/bin/sh", args: []string{"sh", "-c", "codex"}, tty: ttyN},
				62: {parent: 61, image: brewNode, args: []string{"node", codexJS}, tty: ttyN},
			},
			pid: 62, tier: config.TierCritical},
		{name: "Codex from a project's own node_modules, typed",
			procs: map[uint32]proc{50: {parent: 20, image: brewNode, args: []string{"node", localCodex}, stdin: tty, tty: ttyN}},
			pid:   50, tier: config.TierCritical},
		{name: "Codex's script from Downloads, typed",
			procs: map[uint32]proc{50: {parent: 20, image: brewNode, args: []string{"node", dlCodex}, stdin: tty, tty: ttyN}},
			pid:   50, tier: config.TierCritical},
		{name: "an unsigned program outside the package between npm's Codex and the read",
			procs: map[uint32]proc{
				50: {parent: 20, image: brewNode, args: []string{"node", codexLink}, stdin: tty, tty: ttyN},
				51: {parent: 50, image: "/Users/a/bin/helper", args: []string{"helper"}, tty: ttyN},
			},
			pid: 51, tier: config.TierCritical, reason: "no valid signature"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			procs := session()
			for k, v := range tc.procs {
				procs[k] = v
			}
			agentWorld(t, procs, tc.env)
			v, sweeps := verdict(tc.pid, procs[tc.pid].image)
			noBudgetPass(t, tc.pid, procs[tc.pid].image, v)
			if v.Tier != tc.tier || sweeps != tc.sweeps || v.NoStop != tc.noStop || v.Agent != tc.agent {
				t.Errorf("tier %s sweeps %v noStop %v agent %q, want %s %v %v %q: %q", v.Tier, sweeps, v.NoStop, v.Agent, tc.tier, tc.sweeps, tc.noStop, tc.agent, v.Reasons)
			}
			if tc.reason != "" && (len(v.Reasons) == 0 || !strings.Contains(v.Reasons[0], tc.reason)) {
				t.Errorf("reason %q doesn't say %q", v.Reasons, tc.reason)
			}
		})
	}
}

// Trust in coding agents switched off (`aba agents off`): Claude Code and
// npm's Codex are judged like any other program, and are never let off
// freezing or exempt from the sweep rule; switched back on, they are again.
func TestDarwinCodingAgentsUntrusted(t *testing.T) {
	const ttyN = 0x10000003
	cases := []struct {
		name  string
		procs map[uint32]proc
		pid   uint32
		agent string
	}{
		{"OpenCode native CLI", map[uint32]proc{30: {parent: 20, image: openCodeCLI, args: []string{"opencode"}, tty: ttyN}}, 30, "OpenCode"},
		{"Claude Code reading a file itself", map[uint32]proc{30: {parent: 20, image: claudeBin, args: []string{"claude"}, tty: ttyN}}, 30, "Claude Code"},
		{"npm's Codex typed at a terminal", map[uint32]proc{50: {parent: 20, image: brewNode, args: []string{"node", codexLink}, stdin: tty, tty: ttyN}}, 50, "Codex"},
	}
	defer TrustAgents(true)
	for _, tc := range cases {
		procs := session()
		for k, v := range tc.procs {
			procs[k] = v
		}
		agentWorld(t, procs, nil)
		TrustAgents(false)
		if v, sweeps := verdict(tc.pid, procs[tc.pid].image); v.NoStop || sweeps || v.Agent != "" {
			t.Errorf("%s, trust off: noStop %v sweeps %v agent %q (%q)", tc.name, v.NoStop, sweeps, v.Agent, v.Reasons)
		}
		TrustAgents(true)
		if v, _ := verdict(tc.pid, procs[tc.pid].image); !v.NoStop || v.Agent != tc.agent {
			t.Errorf("%s, trust back on: noStop %v agent %q (%q)", tc.name, v.NoStop, v.Agent, v.Reasons)
		}
	}
}

func TestOpenCodeMacIdentity(t *testing.T) {
	for _, sig := range []provenance.Result{
		{}, dev("Other", "OTHERTEAM1", "opencode"), dev("Anomaly Innovations, Inc.", "5NZ4Q7NXJ4", "other"),
		dev("Anomaly Innovations, Inc.", "5NZ4Q7NXJ4", "ai.opencode.desktop.dev"),
	} {
		if _, ok := agentOf(&link{kind: kindApp, name: "opencode", sig: sig}); ok {
			t.Fatalf("unexpected agent for %+v", sig)
		}
	}
}
