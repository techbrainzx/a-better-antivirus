package engine

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// Coding agents at work (see classify's agents.go). Since S04 (round 2) a
// secrets store, real or one of ABA's decoys of one (a browser's passwords,
// a wallet, cloud keys), is never covered by the agent's trust: whoever
// reads one is judged like any program, the agent itself too. Since round 3
// an agent's own search (the agent, or a search program it started) that
// reaches a trap document outside a project is ended with a warning, the
// agent left running; a second such search soon after is critical. Neither
// ever stops the agent's terminal.
func TestCodingAgentsAreNeverFrozen(t *testing.T) {
	const (
		brave    = `C:\Users\bob\AppData\Local\BraveSoftware\Brave-Browser\User Data\Profile 13\Network\Cookies`
		claude   = `C:\Users\bob\.local\bin\claude.exe`
		ps       = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
		pwsh     = `C:\Program Files\PowerShell\7\pwsh.exe`
		wt       = `C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.21.3231.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe`
		svchost  = `C:\Windows\System32\svchost.exe`
		node     = `C:\Program Files\nodejs\node.exe`
		codexPkg = `C:\Users\bob\AppData\Roaming\npm\node_modules\@openai\codex`
		codex    = codexPkg + `\node_modules\@openai\codex-win32-x64\vendor\x86_64-pc-windows-msvc\codex\codex.exe`
		rg       = codexPkg + `\node_modules\@openai\codex-win32-x64\vendor\x86_64-pc-windows-msvc\path\rg.exe`
	)
	docs := `C:\Users\bob\Documents\passwords.txt`
	world := func(preset string) (*Engine, *fakeOps) {
		e, f := setup(preset)
		st := stateWithAll()
		st.Baits["brave-profile"] = &config.BaitState{ID: "brave-profile", Name: "extra profile inside your Brave",
			Files: []config.BaitFile{{Path: brave, Audit: true}}}
		st.Baits["documents-passwords"] = &config.BaitState{ID: "documents-passwords", Name: "passwords.txt in Documents", Files: []config.BaitFile{{Path: docs, Audit: true}}}
		e.Configure(e.cfg, st)
		signed(f, claude, "Anthropic, PBC")
		signed(f, codex, "OpenAI OpCo, LLC")
		signed(f, node, "OpenJS Foundation")
		for _, p := range []string{ps, pwsh, wt, svchost} {
			signed(f, p, "Microsoft Corporation")
		}
		// (Not the real programs' version information and environment.)
		e.classifier.Product = func(img string) string {
			if img == claude {
				return "Claude Code"
			}
			return ""
		}
		e.classifier.Environ = func(uint32) []string { return nil }
		e.cfg.InstantFreeze = true
		return e, f
	}
	typed := []procinfo.Ancestor{{PID: 20, Image: pwsh, CreateTime: 1}, {PID: 10, Image: wt, CreateTime: 1}}

	t.Run("Claude Code's PowerShell, at Strict", func(t *testing.T) {
		e, f := world("strict")
		f.images[40], f.images[30] = ps, claude
		f.cmdlines[40] = `powershell.exe -NoProfile -Command "Get-Content x"`
		f.cmdlines[30], f.cmdlines[20] = "claude", `"`+pwsh+`"`
		f.parents[40] = append([]procinfo.Ancestor{{PID: 30, Image: claude, CreateTime: 1}}, typed...)
		f.parents[30] = typed
		// PowerShell isn't a search program, and a browser's passwords are a
		// store: judged like any program, frozen; the agent and its
		// terminal never.
		if ok, why := e.DecideInstantWhy(40, chromeBait); !ok {
			t.Fatalf("let through mid-open: %s", why)
		}
		e, f = world("strict")
		f.images[40], f.images[30] = ps, claude
		f.cmdlines[40] = `powershell.exe -NoProfile -Command "Get-Content x"`
		f.cmdlines[30], f.cmdlines[20] = "claude", `"`+pwsh+`"`
		f.parents[40] = append([]procinfo.Ancestor{{PID: 30, Image: claude, CreateTime: 1}}, typed...)
		f.parents[30] = typed
		e.HandleAccess(ev(40, ps, chromeBait, 1))
		a := lastAlert(f)
		if a == nil || a.Tier != config.TierCritical || a.Verdict.NoStop || !hasPID(f.suspended, 40) {
			t.Fatalf("%+v (suspended %v)", a, f.suspended)
		}
		for _, pid := range []uint32{30, 20, 10} {
			if hasPID(f.suspended, pid) || hasPID(f.killed, pid) {
				t.Fatalf("the agent or its terminal (pid %d) was stopped: suspended=%v killed=%v", pid, f.suspended, f.killed)
			}
		}
	})

	t.Run("Claude Code rewriting documents in two folders", func(t *testing.T) {
		e, f := world("balanced")
		f.images[30] = claude
		f.cmdlines[30], f.cmdlines[20] = "claude", `"`+pwsh+`"`
		f.parents[30] = typed
		if ok, why := e.DecideInstantOpWhy(30, desktopBait, detect.OpWrite); ok {
			t.Fatalf("one overwrite frozen: %s", why)
		}
		if ok, why := e.DecideInstantOpWhy(30, docs, detect.OpWrite); !ok {
			t.Fatalf("a second folder's overwrite let through: %s", why)
		}
		e, f = world("balanced")
		f.images[30] = claude
		f.cmdlines[30], f.cmdlines[20] = "claude", `"`+pwsh+`"`
		f.parents[30] = typed
		e.HandleAccess(ev(30, claude, desktopBait, 0x2))
		e.HandleAccess(ev(30, claude, docs, 0x2))
		if a := lastAlert(f); a == nil || a.Tier != config.TierCritical || !a.Did(config.ActionFreeze) {
			t.Fatalf("overwrites in two folders: %+v", a)
		}
	})

	npm := func(f *fakeOps, started []procinfo.Ancestor) {
		f.images[60], f.images[50], f.images[45] = rg, codex, node
		f.cmdlines[60], f.cmdlines[50] = "rg key", "codex"
		f.cmdlines[45] = `"` + node + `" "` + codexPkg + `\bin\codex.js"`
		f.cmdlines[20] = `"` + pwsh + `"`
		f.parents[60] = append([]procinfo.Ancestor{{PID: 50, Image: codex, CreateTime: 1}, {PID: 45, Image: node, CreateTime: 1}}, started...)
		f.parents[50] = f.parents[60][1:]
		f.parents[45] = started
	}
	t.Run("npm Codex itself reading a browser bait is judged", func(t *testing.T) {
		e, f := world("strict")
		e.classifier.Environ = func(uint32) []string { return []string{"TEST=1"} }
		npm(f, typed)
		if ok, why := e.DecideInstantWhy(50, chromeBait); !ok {
			t.Fatalf("native Codex let through opening a browser's passwords: %s", why)
		}
	})
	t.Run("npm Codex itself reaching a trap document outside a project", func(t *testing.T) {
		e, f := world("strict")
		e.classifier.Environ = func(uint32) []string { return []string{"TEST=1"} }
		npm(f, typed)
		if ok, why := e.DecideInstantWhy(50, docs); ok || !RefusesOpen(why) {
			t.Fatalf("native Codex frozen, or its open not refused: %v %s", ok, why)
		}
		e.HandleAccess(ev(50, codex, docs, 1))
		a := lastAlert(f)
		if a == nil || a.Tier != config.TierWarn || a.Verdict.AgentSearch == nil || a.Did(config.ActionFreeze) {
			t.Fatalf("expected the agent-search warning, got %+v", a)
		}
		if len(f.suspended) != 0 || len(f.killed) != 0 || len(f.blocked) != 0 || f.isolated != 0 {
			t.Fatalf("stopped: suspended=%v killed=%v blocked=%v isolated=%d", f.suspended, f.killed, f.blocked, f.isolated)
		}
	})
	t.Run("npm Codex without verified native identity is still a command", func(t *testing.T) {
		for _, scenario := range []string{"wrong publisher", "unconfirmed parent", "wrong launcher publisher", "foreign code", "unreadable environment"} {
			t.Run(scenario, func(t *testing.T) {
				e, f := world("balanced")
				npm(f, typed)
				e.classifier.Environ = func(uint32) []string { return []string{"TEST=1"} }
				switch scenario {
				case "wrong publisher":
					signed(f, codex, "Another publisher")
				case "unconfirmed parent":
					f.parents[50][0].Unconfirmed = true
				case "wrong launcher publisher":
					signed(f, node, "Another publisher")
				case "foreign code":
					e.classifier.Environ = func(uint32) []string { return []string{"NODE_OPTIONS=--require other"} }
				case "unreadable environment":
					e.classifier.Environ = func(uint32) []string { return nil }
				}
				if ok, why := e.DecideInstantWhy(50, chromeBait); !ok {
					t.Fatalf("a browser bait allowed: %s", why)
				}
			})
		}
	})
	t.Run("npm's Codex typed in a terminal, its own rg, at Strict", func(t *testing.T) {
		e, f := world("strict")
		npm(f, typed)
		// Its rg (in the agent's npm folder) reaches a trap document outside
		// a project: that search is ended, with a warning; nothing frozen.
		// Ended in its open, before it reads anything (round 4); the open
		// is refused where the watcher can.
		if ok, why := e.DecideInstantWhy(60, docs); ok || !RefusesOpen(why) || !hasPID(f.killed, 60) {
			t.Fatalf("frozen mid-open, or not ended there: %v %s (killed %v)", ok, why, f.killed)
		}
		e.HandleAccess(ev(60, rg, docs, 1))
		if n := len(f.killed); n != 1 {
			t.Fatalf("the search was ended again: killed %v", f.killed)
		}
		a := lastAlert(f)
		if a == nil || a.Tier != config.TierWarn || a.Verdict.AgentSearch == nil || !a.Verdict.AgentSearch.Ended || a.Did(config.ActionFreeze) {
			t.Fatalf("%+v", a)
		}
		if !hasPID(f.killed, 60) || len(f.suspended) != 0 || len(f.blocked) != 0 || f.isolated != 0 {
			t.Fatalf("not just the search ended: suspended=%v killed=%v blocked=%v isolated=%d", f.suspended, f.killed, f.blocked, f.isolated)
		}
		// Another search by the same session (pid 61) right after: critical,
		// that search frozen; the agent and its terminal never.
		f.images[61], f.cmdlines[61], f.parents[61] = rg, "rg key", f.parents[60]
		e.HandleAccess(ev(61, rg, desktopBait, 1))
		a = lastAlert(f)
		if a == nil || a.Tier != config.TierCritical || a.Verdict.NoStop || !hasPID(f.suspended, 61) {
			t.Fatalf("a second search through the agent: %+v (suspended %v)", a, f.suspended)
		}
		for _, pid := range []uint32{50, 45, 20, 10} {
			if hasPID(f.suspended, pid) || hasPID(f.killed, pid) {
				t.Fatalf("the agent or its terminal (pid %d) was stopped: suspended=%v killed=%v", pid, f.suspended, f.killed)
			}
		}
	})
	t.Run("the same rg, Codex started by a scheduled task's command", func(t *testing.T) {
		e, f := world("balanced")
		f.cmdlines[25] = `powershell -c "codex exec x"`
		npm(f, []procinfo.Ancestor{{PID: 25, Image: ps, CreateTime: 1}, {PID: 5, Image: svchost, CreateTime: 1}})
		e.HandleAccess(ev(60, rg, chromeBait, 1))
		a := lastAlert(f)
		if a == nil || a.Tier != config.TierCritical || !a.Did(config.ActionFreeze) || a.Verdict.NoStop {
			t.Fatalf("%+v", a)
		}
	})
}
