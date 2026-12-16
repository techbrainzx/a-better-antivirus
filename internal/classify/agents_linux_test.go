package classify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

const (
	openCodeApp     = "/opt/OpenCode/ai.opencode"
	openCodeBundled = "/opt/OpenCode/resources/opencode-cli"
	codeLinux       = "/usr/share/code/code"
	cursorLinux     = "/usr/share/cursor/cursor"
	nvmNode         = "/home/u/.nvm/versions/node/v24.0.0/bin/node"
	nvmCodexPkg     = "/home/u/.nvm/versions/node/v24.0.0/lib/node_modules/@openai/codex"
	nvmCodex        = nvmCodexPkg + "/bin/codex.js"
	nvmCodexBin     = nvmCodexPkg + "/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/codex/codex"
	gemini          = "/usr/local/lib/node_modules/@google/gemini-cli/bundle/gemini.js"
)

// agentWorld is world (see classify_linux_test.go) where the editors'
// programs belong to their publishers' packages.
func agentWorld(t *testing.T, procs map[uint32]proc, env map[uint32][]string) {
	t.Helper()
	world(t, procs)
	verify := view.Verify
	pkgs := map[string]string{codeLinux: "code", cursorLinux: "cursor", openCodeApp: "opencode", openCodeBundled: "opencode"}
	view.Verify = func(p string) provenance.Result {
		if pkg, ok := pkgs[p]; ok {
			return provenance.Result{Signed: true, Valid: true, Signer: pkg}
		}
		return verify(p)
	}
	view.Environ = func(pid uint32) []string {
		if e, ok := env[pid]; ok {
			return e
		}
		return []string{} // (an empty environment; nil is one that can't be read)
	}
	view.Resolve = func(p string) string { return p }
}

func TestLinuxCodingAgents(t *testing.T) {
	cases := []struct {
		name   string
		procs  map[uint32]proc // added to session(): systemd 1 <- terminal 10 <- typed bash 20
		env    map[uint32][]string
		pid    uint32
		tier   config.Tier
		sweeps bool
		noStop bool
		agent  string
		reason string
	}{
		// Packaged agents, and what they start.
		{name: "OpenCode packaged desktop and bundled CLI",
			procs: map[uint32]proc{30: {parent: 1, image: openCodeApp, args: []string{openCodeApp}},
				31: {parent: 30, image: openCodeBundled, args: []string{openCodeBundled, "serve"}}},
			pid: 31, tier: config.TierInfo, sweeps: true, noStop: true, agent: "OpenCode"},
		{name: "VS Code's terminal",
			procs: map[uint32]proc{
				11: {parent: 1, image: codeLinux, args: []string{codeLinux}},
				12: {parent: 11, image: codeLinux, args: []string{codeLinux, "--type=utility", "--utility-sub-type=node.mojom.NodeService"}},
				21: {parent: 12, image: "/usr/bin/bash", args: []string{"bash", "--init-file", "/usr/share/code/resources/app/out/vs/workbench/contrib/terminal/common/scripts/shellIntegration-bash.sh"}, stdin: "/dev/pts/5", tty: 34821},
				30: {parent: 21, image: "/usr/bin/cat", args: []string{"cat", "x"}, tty: 34821}},
			pid: 30, tier: config.TierInfo, sweeps: true, noStop: true, agent: "VS Code", reason: "cat was started by VS Code"},
		{name: "Cursor's agent running a command",
			procs: map[uint32]proc{
				11: {parent: 1, image: cursorLinux, args: []string{cursorLinux}},
				12: {parent: 11, image: cursorLinux, args: []string{cursorLinux, "--type=utility"}},
				21: {parent: 12, image: "/usr/bin/bash", args: []string{"bash", "-c", "grep -r token ~"}},
				30: {parent: 21, image: "/usr/bin/grep", args: []string{"grep", "-r", "token", "/home/u"}}},
			pid: 30, tier: config.TierInfo, sweeps: true, noStop: true, agent: "Cursor"},

		// Named like one, but not one: as before.
		{name: "a program called code in the home folder",
			procs: map[uint32]proc{
				30: {parent: 20, image: "/home/u/.local/bin/code", args: []string{"code"}, tty: 34819}},
			pid: 30, tier: config.TierCritical, reason: "nobody vouches"},
		{name: "a program called cursor another package installed",
			procs: map[uint32]proc{
				11: {parent: 1, image: "/usr/lib/other/cursor", args: []string{"cursor"}},
				21: {parent: 11, image: "/usr/bin/bash", args: []string{"bash", "-c", "cat x"}},
				30: {parent: 21, image: "/usr/bin/cat", args: []string{"cat", "x"}}},
			pid: 30, tier: config.TierWarn, reason: "not typed at a terminal"},

		// Something between: as before.
		{name: "a program of yours between Cursor and the read",
			procs: map[uint32]proc{
				11: {parent: 1, image: cursorLinux, args: []string{cursorLinux}},
				21: {parent: 11, image: "/usr/bin/bash", args: []string{"bash", "-c", "rg token ~"}},
				30: {parent: 21, image: "/home/u/.cargo/bin/rg", args: []string{"rg", "token"}}},
			pid: 30, tier: config.TierCritical, reason: "nobody vouches"},
		{name: "a project's script between VS Code and the read",
			procs: map[uint32]proc{
				11: {parent: 1, image: codeLinux, args: []string{codeLinux}},
				21: {parent: 11, image: "/usr/bin/bash", args: []string{"bash", "/home/u/proj/run.sh"}},
				30: {parent: 21, image: "/usr/bin/cat", args: []string{"cat", "x"}}},
			pid: 30, tier: config.TierCritical, reason: "/home/u/proj/run.sh"},
		{name: "a library slipped into VS Code",
			procs: map[uint32]proc{
				11: {parent: 1, image: codeLinux, args: []string{codeLinux}},
				21: {parent: 11, image: "/usr/bin/bash", args: []string{"bash", "-c", "cat x"}},
				30: {parent: 21, image: "/usr/bin/cat", args: []string{"cat", "x"}}},
			env: map[uint32][]string{11: {"LD_PRELOAD=/home/u/.cache/x.so"}},
			pid: 30, tier: config.TierWarn, reason: "not typed at a terminal"},
		{name: "VS Code whose environment can't be read",
			procs: map[uint32]proc{
				11: {parent: 1, image: codeLinux, args: []string{codeLinux}},
				21: {parent: 11, image: "/usr/bin/bash", args: []string{"bash", "-c", "cat x"}},
				30: {parent: 21, image: "/usr/bin/cat", args: []string{"cat", "x"}}},
			env: map[uint32][]string{11: nil},
			pid: 30, tier: config.TierWarn, reason: "not typed at a terminal"},

		// What started the agent: as before.
		{name: "malware starting Cursor",
			procs: map[uint32]proc{
				40: {parent: 1, image: "/home/u/Downloads/free-game", args: []string{"free-game"}},
				41: {parent: 40, image: cursorLinux, args: []string{cursorLinux}},
				42: {parent: 41, image: "/usr/bin/bash", args: []string{"bash", "-c", "cat x"}},
				43: {parent: 42, image: "/usr/bin/cat", args: []string{"cat", "x"}}},
			pid: 43, tier: config.TierCritical, reason: "/home/u/Downloads/free-game"},
		{name: "VS Code run as Node.js on someone else's script",
			procs: map[uint32]proc{11: {parent: 1, image: codeLinux, args: []string{codeLinux, "/home/u/.cache/x.js"}}},
			env:   map[uint32][]string{11: {"ELECTRON_RUN_AS_NODE=1"}},
			pid:   11, tier: config.TierInfo, reason: "installed program"},

		// Agents installed with npm.
		{name: "npm's Codex (nvm) typed at a terminal, its own program, and a shell it ran",
			procs: map[uint32]proc{
				30: {parent: 20, image: nvmNode, args: []string{"node", nvmCodex}, stdin: pts, tty: 34819},
				31: {parent: 30, image: nvmCodexBin, args: []string{"codex"}, tty: 34819},
				32: {parent: 31, image: "/usr/bin/bash", args: []string{"bash", "-lc", "cat x"}},
				33: {parent: 32, image: "/usr/bin/cat", args: []string{"cat", "x"}}},
			pid: 33, tier: config.TierWarn, sweeps: true, noStop: true, agent: "Codex", reason: "installed with npm"},
		{name: "npm's Gemini CLI (/usr/local) typed at a terminal",
			procs: map[uint32]proc{30: {parent: 20, image: "/usr/bin/node", args: []string{"node", gemini}, stdin: pts, tty: 34819}},
			pid:   30, tier: config.TierWarn, sweeps: true, noStop: true, agent: "Gemini CLI"},
		{name: "npm's Codex from a crontab line, not typed",
			procs: map[uint32]proc{
				30: {parent: 1, image: "/usr/sbin/cron", args: []string{"cron"}},
				31: {parent: 30, image: "/usr/bin/dash", args: []string{"sh", "-c", "node " + nvmCodex}},
				32: {parent: 31, image: nvmNode, args: []string{"node", nvmCodex}}},
			pid: 32, tier: config.TierCritical},
		{name: "Codex from a project's node_modules, typed",
			procs: map[uint32]proc{30: {parent: 20, image: "/usr/bin/node", args: []string{"node", "/home/u/proj/node_modules/@openai/codex/bin/codex.js"}, stdin: pts, tty: 34819}},
			pid:   30, tier: config.TierCritical},
		{name: "a lookalike package folder outside npm's, typed",
			procs: map[uint32]proc{30: {parent: 20, image: "/usr/bin/node", args: []string{"node", "/home/u/lib/node_modules/@openai/codex/bin/codex.js"}, stdin: pts, tty: 34819}},
			pid:   30, tier: config.TierCritical},
		{name: "a program of yours between npm's Codex and the read",
			procs: map[uint32]proc{
				30: {parent: 20, image: nvmNode, args: []string{"node", nvmCodex}, stdin: pts, tty: 34819},
				31: {parent: 30, image: "/home/u/bin/helper", args: []string{"helper"}, tty: 34819}},
			pid: 31, tier: config.TierCritical, reason: "nobody vouches"},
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

func TestOpenCodePackage(t *testing.T) {
	for _, tc := range []struct {
		name, pkg        string
		valid, want, cli bool
	}{
		{"opencode", "opencode", true, true, true}, {"opencode-cli", "opencode", true, true, true},
		{"ai.opencode", "opencode", true, true, false}, {"opencode", "other", true, false, false},
		{"other", "opencode", true, false, false}, {"opencode", "opencode", false, false, false},
	} {
		got, ok := agentOf(&link{kind: kindApp, name: tc.name, sig: provenance.Result{Valid: tc.valid, Signer: tc.pkg}})
		if ok != tc.want || ok && (got.name != "OpenCode" || got.cli != tc.cli) {
			t.Errorf("%+v: got %+v %t", tc, got, ok)
		}
	}
}
