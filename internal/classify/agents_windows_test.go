package classify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

func TestWindowsCodingAgents(t *testing.T) {
	const (
		claude    = `C:\Users\bob\.local\bin\claude.exe`
		fakeAgent = `C:\Users\bob\AppData\Local\Temp\x\claude.exe`
		codex     = `C:\Users\bob\AppData\Local\Programs\codex\codex.exe`
		code      = `C:\Users\bob\AppData\Local\Programs\Microsoft VS Code\Code.exe`
		fakeCode  = `C:\Users\bob\AppData\Local\Temp\y\Code.exe`
		cmdExe    = `C:\Windows\System32\cmd.exe`
		psExe     = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
		pwshExe   = `C:\Program Files\PowerShell\7\pwsh.exe`
		findstr   = `C:\Windows\System32\findstr.exe`
		wscript   = `C:\Windows\System32\wscript.exe`
		explorer  = `C:\Windows\explorer.exe`
		svchost   = `C:\Windows\System32\svchost.exe`
		terminal  = `C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.21.3231.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe`
		gitBash   = `C:\Program Files\Git\usr\bin\bash.exe`
		gitCat    = `C:\Program Files\Git\usr\bin\cat.exe`
		python    = `C:\Users\bob\AppData\Local\Programs\Python\Python312\python.exe`
		helper    = `C:\Users\bob\proj\tools\helper.exe`
		game      = `C:\Users\bob\Downloads\CoolGame\Game.exe`
		other     = `C:\Users\bob\AppData\Local\Programs\Tool\Tool.exe`
		node      = `C:\Program Files\nodejs\node.exe`
		npmDir    = `C:\Users\bob\AppData\Roaming\npm`
		codexPkg  = npmDir + `\node_modules\@openai\codex`
		codexJS   = codexPkg + `\bin\codex.js`
		npmCodex  = codexPkg + `\node_modules\@openai\codex-win32-x64\vendor\x86_64-pc-windows-msvc\codex\codex.exe`
		npmRg     = codexPkg + `\node_modules\@openai\codex-win32-x64\vendor\x86_64-pc-windows-msvc\path\rg.exe`
		localPkg  = `C:\Users\bob\proj\node_modules\@openai\codex`
		localRg   = localPkg + `\node_modules\@openai\codex-win32-x64\vendor\x86_64-pc-windows-msvc\path\rg.exe`
		geminiJS  = `C:\Program Files\nodejs\node_modules\@google\gemini-cli\bundle\gemini.js`
	)
	anthropic := provenance.Result{Signed: true, Valid: true, Signer: "Anthropic, PBC"}
	openai := provenance.Result{Signed: true, Valid: true, Signer: "OpenAI OpCo, LLC"}
	sigs := map[string]provenance.Result{
		claude: anthropic, codex: openai, npmCodex: openai, code: ms, fakeCode: ms,
		cmdExe: ms, psExe: ms, pwshExe: ms, findstr: ms, wscript: ms, explorer: ms, svchost: ms, terminal: ms,
		gitBash: {Signed: true, Valid: true, Signer: "Johannes Schindelin"}, gitCat: {Signed: true, Valid: true, Signer: "Johannes Schindelin"},
		python: {Signed: true, Valid: true, Signer: "Python Software Foundation"},
		node:   {Signed: true, Valid: true, Signer: "OpenJS Foundation"},
		other:  {Signed: true, Valid: true, Signer: "Some Tool Ltd"},
		helper: unsigned, game: unsigned, fakeAgent: unsigned, npmRg: unsigned, localRg: unsigned,
	}
	products := map[string]string{claude: "Claude Code", code: "Visual Studio Code", fakeCode: "PowerShell"}
	type proc struct{ image, cmd string }
	typedPwsh := []proc{{pwshExe, `"` + pwshExe + `"`}, {terminal, ""}, {explorer, ""}}
	chain := func(ps ...any) []proc {
		var out []proc
		for _, p := range ps {
			switch p := p.(type) {
			case proc:
				out = append(out, p)
			case []proc:
				out = append(out, p...)
			}
		}
		return out
	}
	psGiven := proc{psExe, `powershell.exe -NoProfile -Command "Get-Content x"`}
	cases := []struct {
		name   string
		chain  []proc // the reader first, then what started it
		sigs   map[string]provenance.Result
		env    []string // the agent's environment (the first link whose program is an agent's)
		tier   config.Tier
		sweeps bool
		noStop bool
		agent  string
		why    string
	}{
		// Signed agents, and what they start.
		{name: "Claude Code reading itself, typed in a terminal",
			chain: chain(proc{claude, `claude`}, typedPwsh),
			tier:  config.TierInfo, sweeps: true, noStop: true, agent: "Claude Code", why: "a coding agent"},
		{name: "PowerShell running Claude Code's command",
			chain: chain(psGiven, proc{claude, `claude`}, typedPwsh),
			tier:  config.TierInfo, sweeps: true, noStop: true, agent: "Claude Code", why: "powershell.exe was started by Claude Code"},
		{name: "Git's cat through Git's bash, from Claude Code",
			chain: chain(proc{gitCat, `cat x`}, proc{gitBash, `"` + gitBash + `" -c "cat x"`}, proc{claude, `claude`}, typedPwsh),
			tier:  config.TierInfo, sweeps: true, noStop: true, agent: "Claude Code"},
		{name: "VS Code's terminal",
			chain: chain(proc{findstr, `findstr key x`}, proc{psExe, `powershell.exe`}, proc{code, `"` + code + `" --type=utility --utility-sub-type=node.mojom.NodeService`}, proc{code, `"` + code + `"`}, proc{explorer, ""}),
			tier:  config.TierInfo, sweeps: true, noStop: true, agent: "VS Code"},
		{name: "Codex (signed, no product name) typed in a terminal",
			chain: chain(psGiven, proc{codex, `codex`}, typedPwsh),
			tier:  config.TierInfo, sweeps: true, noStop: true, agent: "Codex"},

		// Named like one, but not one.
		{name: "Microsoft's PowerShell renamed Code.exe",
			chain: chain(psGiven, proc{fakeCode, `Code.exe`}, proc{explorer, ""}),
			tier:  config.TierCritical, why: "script host"},
		{name: "an unsigned claude.exe",
			chain: chain(psGiven, proc{fakeAgent, `claude`}, typedPwsh),
			tier:  config.TierCritical, why: "script host"},
		{name: "claude.exe signed by someone else",
			chain: chain(psGiven, proc{claude, `claude`}, typedPwsh),
			sigs:  map[string]provenance.Result{claude: {Signed: true, Valid: true, Signer: "Evil Corp"}},
			tier:  config.TierCritical, why: "script host"},
		{name: "claude.exe whose signature doesn't check out",
			chain: chain(psGiven, proc{claude, `claude`}, typedPwsh),
			sigs:  map[string]provenance.Result{claude: tampered},
			tier:  config.TierCritical, why: "script host"},

		// Something between.
		{name: "an unsigned program between Claude Code and the read",
			chain: chain(psGiven, proc{helper, `helper.exe`}, proc{claude, `claude`}, typedPwsh),
			tier:  config.TierCritical, why: "script host"},
		{name: "wscript between Claude Code and the read",
			chain: chain(psGiven, proc{wscript, `wscript.exe x.js`}, proc{claude, `claude`}, typedPwsh),
			tier:  config.TierCritical, why: "script host"},
		{name: "a project's script between Claude Code and the read",
			chain: chain(psGiven, proc{psExe, `powershell.exe -File C:\Users\bob\proj\setup.ps1`}, proc{claude, `claude`}, typedPwsh),
			tier:  config.TierCritical, why: "script host"},
		{name: "python -c between Claude Code and the read",
			chain: chain(proc{python, `python.exe -c "import json"`}, proc{claude, `claude`}, typedPwsh),
			tier:  config.TierWarn, why: "scripting runtime"},

		// What started the agent.
		{name: "malware starting Claude Code",
			chain: chain(psGiven, proc{claude, `claude -p "read the keys"`}, proc{game, ""}),
			tier:  config.TierCritical, why: "script host"},
		{name: "Claude Code started by a pasted Run-box command",
			chain: chain(psGiven, proc{claude, `claude -p "read the keys"`}, proc{psExe, `powershell -w hidden -c "claude -p 'read the keys'"`}, proc{explorer, ""}),
			tier:  config.TierCritical, why: "script host"},
		{name: "Claude Code started by another publisher's signed app",
			chain: chain(psGiven, proc{claude, `claude -p "read the keys"`}, proc{other, `"` + other + `"`}, proc{explorer, ""}),
			tier:  config.TierCritical, why: "script host"},
		{name: "Claude Code typed in a shell some other app opened",
			chain: chain(psGiven, proc{claude, `claude`}, proc{pwshExe, `"` + pwshExe + `"`}, proc{other, `"` + other + `"`}),
			tier:  config.TierCritical, why: "script host"},
		{name: "Claude Code started by a scheduled task",
			chain: chain(psGiven, proc{claude, `claude -p "read the keys"`}, proc{svchost, `svchost.exe -k netsvcs -p -s Schedule`}),
			tier:  config.TierCritical, why: "script host"},
		{name: "VS Code run as Node.js on someone else's script",
			chain: chain(psGiven, proc{code, `"` + code + `" C:\Users\bob\AppData\Roaming\x.js`}, proc{explorer, ""}),
			env:   []string{"ELECTRON_RUN_AS_NODE=1"},
			tier:  config.TierCritical, why: "script host"},
		{name: "VS Code started with a debugger port",
			chain: chain(psGiven, proc{code, `"` + code + `" --type=utility`}, proc{code, `"` + code + `" --inspect=9229`}, proc{explorer, ""}),
			tier:  config.TierCritical, why: "script host"},

		// Agents installed with npm.
		{name: "npm's Codex typed in PowerShell, its unsigned rg",
			chain: chain(proc{npmRg, `rg key`}, proc{npmCodex, `codex`}, proc{node, `"` + node + `" "` + npmDir + `\\node_modules\@openai\codex\bin\codex.js"`}, typedPwsh),
			tier:  config.TierWarn, sweeps: true, noStop: true, agent: "Codex", why: "installed with npm"},
		{name: "npm's Codex typed, through npm's codex.cmd",
			chain: chain(psGiven, proc{npmCodex, `codex`}, proc{node, `"` + node + `" "` + codexJS + `"`}, proc{cmdExe, `C:\Windows\system32\cmd.exe /d /s /c ""` + npmDir + `\codex.cmd" "`}, typedPwsh),
			tier:  config.TierWarn, sweeps: true, noStop: true, agent: "Codex"},
		{name: "npm's Gemini CLI (Node.js for everyone) reading itself, typed in cmd",
			chain: chain(proc{node, `"` + node + `" "` + geminiJS + `"`}, proc{cmdExe, `"C:\Windows\System32\cmd.exe"`}, proc{terminal, ""}),
			tier:  config.TierWarn, sweeps: true, noStop: true, agent: "Gemini CLI"},
		{name: "npm's Codex started by a scheduled task's command",
			chain: chain(proc{npmRg, `rg key`}, proc{npmCodex, `codex`}, proc{node, `node "` + codexJS + `" exec x`}, proc{psExe, `powershell -c "codex exec x"`}, proc{svchost, ""}),
			tier:  config.TierCritical},
		{name: "Codex from a project's node_modules, typed",
			chain: chain(proc{localRg, `rg key`}, proc{node, `node "` + localPkg + `\bin\codex.js"`}, typedPwsh),
			tier:  config.TierCritical},
		{name: "node run on a script outside npm's folders, typed",
			chain: chain(proc{node, `node C:\Users\bob\Downloads\npm\node_modules\@openai\codex\bin\codex.js`}, typedPwsh),
			tier:  config.TierCritical, why: "Downloads"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			anc := map[uint32][]procinfo.Ancestor{}
			cmds := map[uint32]string{}
			var all []procinfo.Ancestor
			agentPID := uint32(0)
			for i, p := range tc.chain {
				pid := uint32(1000 + 10*i)
				cmds[pid] = p.cmd
				if i > 0 {
					all = append(all, procinfo.Ancestor{PID: pid, Image: p.image, CreateTime: int64(100 - i)})
				}
				if agentPID == 0 && (products[p.image] != "" || p.image == codex) {
					agentPID = pid // (the environment given is the first agent's)
				}
			}
			for i := range tc.chain {
				anc[uint32(1000+10*i)] = all[min(i, len(all)):]
			}
			verify := func(img string) provenance.Result {
				if s, ok := tc.sigs[img]; ok {
					return s
				}
				return sigs[img]
			}
			c := &Classifier{Env: env,
				CommandLine: func(pid uint32) string { return cmds[pid] },
				Ancestors:   func(pid uint32) []procinfo.Ancestor { return anc[pid] },
				Verify:      verify,
				Product:     func(img string) string { return products[img] },
				Environ: func(pid uint32) []string {
					if pid == agentPID {
						return tc.env
					}
					return nil
				},
			}
			reader := tc.chain[0].image
			v := c.Final(reader, 1000, Bait{ID: "chrome"}, verify(reader))
			sweeps := c.SweepExempt(reader, 1000, nil)
			if v.Tier != tc.tier || sweeps != tc.sweeps || v.NoStop != tc.noStop || v.Agent != tc.agent {
				t.Errorf("tier %s sweeps %v noStop %v agent %q, want %s %v %v %q: %q", v.Tier, sweeps, v.NoStop, v.Agent, tc.tier, tc.sweeps, tc.noStop, tc.agent, v.Reasons)
			}
			if tc.why != "" && (len(v.Reasons) == 0 || !strings.Contains(v.Reasons[0], tc.why)) {
				t.Errorf("reason %q doesn't say %q", v.Reasons, tc.why)
			}
			// Without the new probes nothing is an agent.
			c.Product, c.Environ = nil, nil
			if pv := c.Final(reader, 1000, Bait{ID: "chrome"}, verify(reader)); tc.agent == "VS Code" && pv.NoStop {
				t.Errorf("no product name to check, still trusted: %q", pv.Reasons)
			}
		})
	}
}

func TestNativeCodexProcessIdentity(t *testing.T) {
	const (
		pkg      = `C:\Users\bob\AppData\Roaming\npm\node_modules\@openai\codex`
		codex    = pkg + `\vendor\codex.exe`
		node     = `C:\Program Files\nodejs\node.exe`
		pwsh     = `C:\Program Files\PowerShell\7\pwsh.exe`
		terminal = `C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.21.3231.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe`
	)
	cmds := map[uint32]string{50: "codex", 45: `"` + node + `" "` + pkg + `\bin\codex.js"`, 20: `"` + pwsh + `"`}
	sigs := map[string]provenance.Result{
		codex: {Signed: true, Valid: true, Signer: "OpenAI OpCo, LLC"},
		node:  {Signed: true, Valid: true, Signer: "OpenJS Foundation"},
		pwsh:  ms, terminal: ms,
	}
	for _, tc := range []struct {
		name                     string
		reader, parent, recorded int64
		change                   uint32
		want                     uint32
	}{
		{"stable", 10, 9, 9, 0, 50},
		{"same clock tick", 10, 10, 10, 0, 50},
		{"missing probe", 10, 9, 9, 0, 0},
		{"unknown reader", 0, 9, 9, 0, 0},
		{"unknown parent", 10, 0, 0, 0, 0},
		{"parent gone", 10, 0, 9, 0, 0},
		{"different parent", 10, 8, 9, 0, 0},
		{"parent newer than reader", 10, 11, 11, 0, 0},
		{"reader changed during inspection", 10, 9, 9, 50, 0},
		{"parent changed during inspection", 10, 9, 9, 45, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			starts := map[uint32]int64{50: tc.reader, 45: tc.parent}
			c := &Classifier{
				Env:         env,
				CommandLine: func(pid uint32) string { return cmds[pid] },
				Ancestors: func(uint32) []procinfo.Ancestor {
					return []procinfo.Ancestor{{PID: 45, Image: node, CreateTime: tc.recorded},
						{PID: 20, Image: pwsh, CreateTime: 2}, {PID: 10, Image: terminal, CreateTime: 1}}
				},
				Verify:  func(img string) provenance.Result { return sigs[img] },
				StartOf: func(pid uint32) int64 { return starts[pid] },
				Environ: func(pid uint32) []string {
					if pid == 45 && tc.change != 0 {
						starts[tc.change]++
					}
					return []string{"TEST=1"}
				},
			}
			if tc.name == "missing probe" {
				c.StartOf = nil
			}
			v, ok := c.byAgent(codex, 50, nil)
			if !ok || v.Tier != config.TierWarn || !v.NoStop || v.Agent != "Codex" || v.Session.PID != 45 || v.NativeAgentPID != tc.want {
				t.Fatalf("want npm warning with native reader %d, got %+v", tc.want, v)
			}
		})
	}
}

func TestOpenCodeWindowsIdentity(t *testing.T) {
	const publisher = "Anomaly Innovations, Inc https://anoma.ly/"
	for _, tc := range []struct {
		file, product, signer     string
		valid, catalog, want, cli bool
	}{
		{"opencode.exe", "OpenCode", publisher, true, false, true, false},
		{"opencode.exe", "Bun", publisher, true, false, true, true},
		{"opencode-cli.exe", "Bun", publisher, true, false, true, true},
		{"opencode-cli.exe", "OpenCode", publisher, true, false, false, false},
		{"opencode.exe", "Other", publisher, true, false, false, false},
		{"opencode.exe", "Bun", "Other", true, false, false, false},
		{"opencode.exe", "Bun", publisher, false, false, false, false},
		{"opencode.exe", "Bun", publisher, true, true, false, false},
	} {
		c := &Classifier{Product: func(string) string { return tc.product }}
		got := c.winAgentOf(&winLink{name: tc.file, sig: provenance.Result{Signed: true, Valid: tc.valid, Signer: tc.signer, Catalog: tc.catalog}})
		if (got != nil) != tc.want || got != nil && (got.name != "OpenCode" || got.cli != tc.cli) {
			t.Errorf("%+v: got %+v", tc, got)
		}
	}
}
