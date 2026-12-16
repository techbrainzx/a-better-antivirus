package classify

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/cmdline"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// A signed Java or Python started by an unsigned program in your folders
// (issue #101: HappnMovie.exe, a fake movie app in AppData\Local\Programs,
// running a bundled javaw.exe on a jar in AppData) is a stealer; the same
// runtime started by you, your tools or a signed launcher is not.
func TestRuntimeJudgedByItsLauncher(t *testing.T) {
	const (
		javaw     = `C:\Users\Admin\AppData\Local\java\java\bin\javaw.exe`
		javawPF   = `C:\Program Files\Eclipse Adoptium\jre-21.0.5.11-hotspot\bin\javaw.exe`
		javaPF    = `C:\Program Files\Eclipse Adoptium\jdk-21.0.5.11-hotspot\bin\java.exe`
		happn     = `C:\Users\Admin\AppData\Local\Programs\lmyo1jy\HappnMovie.exe`
		cmdExe    = `C:\Windows\System32\cmd.exe`
		conhost   = `C:\Windows\System32\conhost.exe`
		psExe     = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
		pwshExe   = `C:\Program Files\PowerShell\7\pwsh.exe`
		explorer  = `C:\Windows\explorer.exe`
		terminal  = `C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.21.3231.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe`
		vscode    = `C:\Users\bob\AppData\Local\Programs\Microsoft VS Code\Code.exe`
		python    = `C:\Users\bob\AppData\Local\Programs\Python\Python312\python.exe`
		pyLaunch  = `C:\Windows\py.exe`
		blackExe  = `C:\Users\bob\AppData\Local\Programs\Python\Python312\Scripts\black.exe`
		venvPy    = `C:\Users\bob\code\site\.venv\Scripts\python.exe`
		venvTool  = `C:\Users\bob\code\site\.venv\Scripts\pytest.exe`
		uvTool    = `C:\Users\bob\.local\bin\ruff-lsp.exe`
		oldTool   = `C:\Users\bob\AppData\Roaming\Python\Scripts\tool.exe`
		node      = `C:\Program Files\nodejs\node.exe`
		scoopPy   = `C:\Users\bob\scoop\shims\python.exe`
		scoopReal = `C:\Users\bob\scoop\apps\python\current\python.exe`
		gitBash   = `C:\Users\bob\AppData\Local\Programs\Git\usr\bin\bash.exe`
		mintty    = `C:\Users\bob\AppData\Local\Programs\Git\usr\bin\mintty.exe`
		mcLaunch  = `C:\Users\bob\AppData\Local\Programs\Minecraft Launcher\MinecraftLauncher.exe`
		mcJava    = `C:\Users\bob\AppData\Roaming\.minecraft\runtime\java-runtime-delta\windows-x64\java-runtime-delta\bin\javaw.exe`
		idea      = `C:\Users\bob\AppData\Local\Programs\IntelliJ IDEA Community Edition\bin\idea64.exe`
		svchost   = `C:\Windows\System32\svchost.exe`
		services  = `C:\Windows\System32\services.exe`
		pfApp     = `C:\Program Files\OldVendor\launcher.exe`
		pd        = `C:\ProgramData\updater\upd.exe`
		dl        = `C:\Users\bob\Downloads\CoolGame\Game.exe`
		fakeCmd   = `C:\Users\bob\AppData\Roaming\sys\cmd.exe`
		fakeJava  = `C:\Users\bob\AppData\Roaming\sys\java.exe`
		trusted   = `C:\Users\bob\AppData\Local\Programs\HomeTool\HomeTool.exe`
		ownApp    = `C:\Users\bob\Games\Happn\Happn.exe`
		ownPy     = `C:\Users\bob\Games\Happn\runtime\python.exe`
		dlScripts = `C:\Users\bob\AppData\Local\Happn\Scripts\Happn.exe`
		dlPy      = `C:\Users\bob\Downloads\pkg\python.exe`
		inScripts = `C:\Users\bob\AppData\Local\Tool\Scripts\tool.exe`
	)
	marked := map[string]bool{dlScripts: true}
	oracle := provenance.Result{Signed: true, Valid: true, Signer: "Oracle America, Inc."}
	psf := provenance.Result{Signed: true, Valid: true, Signer: "Python Software Foundation"}
	sigs := map[string]provenance.Result{
		javaw: oracle, javawPF: oracle, javaPF: oracle, mcJava: oracle,
		cmdExe: ms, conhost: ms, psExe: ms, pwshExe: ms, explorer: ms, terminal: ms, vscode: ms, svchost: ms, services: ms,
		python: psf, pyLaunch: psf, venvPy: psf, scoopReal: psf, ownPy: psf, dlPy: psf,
		node:     {Signed: true, Valid: true, Signer: "OpenJS Foundation"},
		mcLaunch: {Signed: true, Valid: true, Signer: "Mojang AB"},
		idea:     {Signed: true, Valid: true, Signer: "JetBrains s.r.o."},
		happn:    unsigned, pfApp: unsigned, pd: unsigned, dl: tampered, fakeCmd: unsigned, fakeJava: unsigned, trusted: unsigned,
		blackExe: unsigned, venvTool: unsigned, uvTool: unsigned, oldTool: unsigned, scoopPy: unsigned, gitBash: unsigned, mintty: unsigned,
		ownApp: unsigned, dlScripts: unsigned, inScripts: unsigned,
	}
	type proc struct {
		image, cmd string
	}
	cases := []struct {
		name  string
		chain []proc // the reader first, then what started it, parent first
		bait  string
		rules []config.IgnoreRule
		sigs  map[string]provenance.Result // overrides
		tier  config.Tier
		why   string // in the first reason
	}{
		// What issue #101 saw, and the same through a console.
		{"stealer chain (#101)", []proc{{javaw, `C:\Users\Admin\AppData\Local\java\java\bin\javaw.exe -jar C:\Users\Admin\AppData\Local\java\app.jar`}, {happn, ""}},
			"chrome", nil, nil, config.TierCritical,
			`javaw.exe was started by HappnMovie.exe, an unsigned program in your AppData folder (C:\Users\Admin\AppData\Local\Programs\lmyo1jy): typical of stealers disguised as games, movie apps and tools`},
		{"through cmd.exe and conhost", []proc{{javaw, ""}, {cmdExe, ""}, {conhost, ""}, {happn, ""}}, "discord", nil, nil, config.TierCritical,
			"javaw.exe was started by HappnMovie.exe (through cmd.exe, conhost.exe), an unsigned program"},
		{"through PowerShell 7", []proc{{javawPF, ""}, {pwshExe, ""}, {happn, ""}}, "discord", nil, nil, config.TierCritical, "(through pwsh.exe)"},
		{"through java.exe", []proc{{javawPF, ""}, {javaPF, ""}, {happn, ""}}, "", nil, nil, config.TierCritical, "(through java.exe)"},
		{"from Downloads, bad signature", []proc{{node, ""}, {dl, ""}}, "", nil, nil, config.TierCritical, "a program whose signature doesn't check out in your Downloads folder"},
		{"from ProgramData", []proc{{python, ""}, {pd, ""}}, "", nil, nil, config.TierCritical, "in the ProgramData folder"},
		// Only a launcher where pip, pipx and uv put theirs, made on this
		// PC, run by a Python that isn't where downloads land, is a script
		// launcher; and it's looked past, to what started it.
		{"an app with a Python of its own told to run the app", []proc{{ownPy, `"` + ownPy + `" "` + ownApp + `"`}, {ownApp, ""}, {explorer, ""}}, "", nil, nil, config.TierCritical, "started by Happn.exe, an unsigned program"},
		{"a downloaded launcher in a Scripts folder", []proc{{python, `"` + python + `" "` + dlScripts + `"`}, {dlScripts, ""}, {explorer, ""}}, "", nil, nil, config.TierCritical, "started by Happn.exe, an unsigned program"},
		{"a launcher run by a Python in Downloads", []proc{{dlPy, `"` + dlPy + `" "` + inScripts + `"`}, {inScripts, ""}, {cmdExe, ""}}, "", nil, nil, config.TierCritical, "started by tool.exe, an unsigned program"},
		{"pip's launcher started by an unsigned program", []proc{{python, `"` + python + `" "` + blackExe + `" .`}, {blackExe, ""}, {happn, ""}}, "", nil, nil, config.TierCritical, "started by HappnMovie.exe (through black.exe), an unsigned program"},
		{"signature not checked in time", []proc{{javaw, ""}, {happn, ""}}, "", nil,
			map[string]provenance.Result{happn: {Unknown: true, Unchecked: provenance.UncheckedSlow, Error: "slow"}}, config.TierCritical, "couldn't check in time"},
		{"a copy of cmd.exe in AppData is a launcher", []proc{{javaw, ""}, {fakeCmd, ""}, {explorer, ""}}, "", nil, nil, config.TierCritical, "started by cmd.exe, an unsigned"},
		{"an unsigned java.exe is a launcher", []proc{{javaw, ""}, {fakeJava, ""}, {explorer, ""}}, "", nil, nil, config.TierCritical, "started by java.exe, an unsigned"},

		// The launcher can't be judged: as before.
		{"launcher exited", []proc{{javaw, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"too many go-betweens", []proc{{javaw, ""}, {cmdExe, ""}, {cmdExe, ""}, {cmdExe, ""}, {cmdExe, ""}, {cmdExe, ""}, {happn, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"launcher's file unknown", []proc{{javaw, ""}, {"", ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},

		// Normal use stays a warning.
		{"python from Explorer", []proc{{python, `"` + python + `" C:\Users\bob\code\sync.py`}, {explorer, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"python from cmd in Windows Terminal", []proc{{python, ""}, {cmdExe, ""}, {terminal, ""}, {explorer, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"python from PowerShell in VS Code", []proc{{python, ""}, {psExe, ""}, {vscode, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"python through py.exe", []proc{{python, ""}, {pyLaunch, ""}, {cmdExe, ""}, {terminal, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"pip's launcher (black.exe)", []proc{{python, `"` + python + `" "` + blackExe + `" .`}, {blackExe, ""}, {cmdExe, ""}, {terminal, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"a venv's tool, through the venv's python.exe", []proc{{python, `"` + python + `" -X utf8 "` + venvTool + `" -q`}, {venvPy, `"` + venvPy + `" "` + venvTool + `" -q`}, {venvTool, ""}, {psExe, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"uv's tool launcher", []proc{{python, `"` + python + `" ` + uvTool}, {uvTool, ""}, {pwshExe, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"setuptools' launcher and its -script.py", []proc{{python, `"` + python + `" "C:\Users\bob\AppData\Roaming\Python\Scripts\tool-script.py"`}, {oldTool, ""}, {cmdExe, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"node from a terminal", []proc{{node, `"` + node + `" C:\Users\bob\AppData\Roaming\npm\node_modules\x\cli.js`}, {cmdExe, ""}, {terminal, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"Scoop's shim", []proc{{scoopReal, ""}, {scoopPy, ""}, {terminal, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"Git Bash", []proc{{python, ""}, {gitBash, ""}, {mintty, ""}, {explorer, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"signed Minecraft launcher", []proc{{mcJava, ""}, {mcLaunch, ""}, {explorer, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"Gradle daemon under IntelliJ", []proc{{javawPF, ""}, {javaPF, ""}, {idea, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"started by a service", []proc{{javawPF, ""}, {services, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"started by Task Scheduler", []proc{{javaw, ""}, {svchost, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"unsigned launcher in Program Files", []proc{{javawPF, ""}, {pfApp, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"a launcher you trusted", []proc{{javaw, ""}, {trusted, ""}}, "discord", []config.IgnoreRule{{Path: trusted}}, nil, config.TierWarn, "scripting runtime"},
		{"a launcher you trusted for another bait", []proc{{javaw, ""}, {trusted, ""}}, "discord", []config.IgnoreRule{{Path: trusted, Baits: []string{"chrome"}}}, nil, config.TierCritical, "started by HomeTool.exe"},
	}
	for _, tc := range cases {
		anc := map[uint32][]procinfo.Ancestor{}
		cmds := map[uint32]string{}
		var all []procinfo.Ancestor
		for i, p := range tc.chain {
			pid := uint32(1000 + 10*i)
			cmds[pid] = p.cmd
			if i > 0 {
				all = append(all, procinfo.Ancestor{PID: pid, Image: p.image, CreateTime: int64(100 - i)})
			}
		}
		for i := range tc.chain {
			anc[uint32(1000+10*i)] = all[min(i, len(all)):]
		}
		c := &Classifier{Env: env, Ignore: tc.rules,
			CommandLine: func(pid uint32) string { return cmds[pid] },
			Ancestors:   func(pid uint32) []procinfo.Ancestor { return anc[pid] },
			Verify: func(img string) provenance.Result {
				if s, ok := tc.sigs[img]; ok {
					return s
				}
				return sigs[img]
			},
			Downloaded: func(p string) bool { return marked[p] },
		}
		reader := tc.chain[0].image
		v := c.Final(reader, 1000, Bait{ID: tc.bait}, sigs[reader])
		if v.Tier != tc.tier || len(v.Reasons) == 0 || !strings.Contains(v.Reasons[0], tc.why) {
			t.Errorf("%s: got %s %q; want %s with %q", tc.name, v.Tier, v.Reasons, tc.tier, tc.why)
		}
		// The same goes for a relative of a reader being frozen with it
		// (no bait: see the engine's partOfIt).
		if pv := c.Final(reader, 1000, Bait{}, sigs[reader]); (pv.Tier == config.TierCritical) != (tc.tier == config.TierCritical) && tc.rules == nil {
			t.Errorf("%s, as a relative: %s %q", tc.name, pv.Tier, pv.Reasons)
		}
	}
}

// A runtime running a script from where downloads land is critical by that
// alone, whoever started it; and without the probes nothing changes.
func TestLauncherRuleNeedsItsProbes(t *testing.T) {
	javaw := `C:\Users\Admin\AppData\Local\java\java\bin\javaw.exe`
	oracle := provenance.Result{Signed: true, Valid: true, Signer: "Oracle America, Inc."}
	c := &Classifier{Env: env}
	if v := c.Final(javaw, 5, Bait{ID: "chrome"}, oracle); v.Tier != config.TierWarn {
		t.Fatalf("no probes: %+v", v)
	}
	c.Ancestors = func(uint32) []procinfo.Ancestor {
		return []procinfo.Ancestor{{PID: 4, Image: `C:\Users\Admin\AppData\Local\Programs\x\x.exe`}}
	}
	if v := c.Final(javaw, 5, Bait{ID: "chrome"}, oracle); v.Tier != config.TierWarn {
		t.Fatalf("no signature check: %+v", v)
	}
	c.Verify = func(string) provenance.Result { return unsigned }
	if v := c.Prelim(javaw, 5, Bait{ID: "chrome"}); v.Tier != config.TierCritical || !strings.Contains(v.Reasons[0], "unsigned scripting runtime") {
		t.Fatalf("before its own signature is known a runtime is held as unsigned: %+v", v)
	}
	c.CommandLine = func(uint32) string { return `"` + javaw + `" -jar C:\Users\Admin\Desktop\game.jar` }
	if v := c.Final(javaw, 5, Bait{ID: "chrome"}, oracle); v.Tier != config.TierCritical || !strings.Contains(v.Reasons[0], "from your Desktop") {
		t.Fatalf("a dropped script says it first: %+v", v)
	}
}

func TestPythonScript(t *testing.T) {
	for cmd, want := range map[string]string{
		`python.exe C:\a\b.py x`:               `C:\a\b.py`,
		`python.exe -u -X utf8 -W ignore b.py`: `b.py`,
		`python.exe -c "print(1)" b.py`:        ``,
		`python.exe -m pip install x`:          ``,
		`python.exe -mpip`:                     ``,
		`python.exe -E -s "C:\S\black.exe" .`:  `C:\S\black.exe`,
		`python.exe -- x.py`:                   `x.py`,
		`python.exe -`:                         ``,
		`python.exe`:                           ``,
	} {
		if got := pythonScript(cmdline.Windows(cmd)[1:]); got != want {
			t.Errorf("%s: %q, want %q", cmd, got, want)
		}
	}
}

// The launcher may have exited by the time its runtime reads the bait (issue
// #101, BigoApp: the fake app starts javaw.exe detached and closes; the jar
// may restart Java as administrator and leave). ABA's record of what started
// what still names it (Exited), and it's judged by its file as before.
func TestRuntimeJudgedByALauncherThatHasExited(t *testing.T) {
	const (
		javaw    = `C:\Users\Admin\AppData\Local\java\java\bin\javaw.exe`
		bigo     = `C:\Users\Admin\AppData\Local\Programs\m14i33\BigoApp.exe`
		explorer = `C:\Windows\explorer.exe`
		mcLaunch = `C:\Users\bob\AppData\Local\Programs\Minecraft Launcher\MinecraftLauncher.exe`
		python   = `C:\Users\bob\AppData\Local\Programs\Python\Python312\python.exe`
		venvPy   = `C:\Users\bob\code\site\.venv\Scripts\python.exe`
		blackExe = `C:\Users\bob\AppData\Local\Programs\Python\Python312\Scripts\black.exe`
		cmdExe   = `C:\Windows\System32\cmd.exe`
	)
	oracle := provenance.Result{Signed: true, Valid: true, Signer: "Oracle America, Inc."}
	psf := provenance.Result{Signed: true, Valid: true, Signer: "Python Software Foundation"}
	gone := provenance.Result{Error: "not checked: it isn't there"}
	sigs := map[string]provenance.Result{
		javaw: oracle, python: psf, venvPy: psf, explorer: ms, cmdExe: ms,
		mcLaunch: {Signed: true, Valid: true, Signer: "Mojang AB"},
		bigo:     unsigned, blackExe: unsigned,
	}
	type anc struct {
		image  string
		exited bool
		cmd    string // what that PID's command line says now
	}
	cases := []struct {
		name   string
		reader string
		cmd    string
		chain  []anc
		rules  []config.IgnoreRule
		sigs   map[string]provenance.Result
		tier   config.Tier
		why    string
	}{
		{"exited unsigned launcher (BigoApp)", javaw, "", []anc{{bigo, true, ""}, {explorer, false, ""}}, nil, nil, config.TierCritical,
			`javaw.exe was started by BigoApp.exe, which has exited, an unsigned program in your AppData folder (C:\Users\Admin\AppData\Local\Programs\m14i33): typical of stealers`},
		{"restarted as administrator through an exited Java", javaw, "", []anc{{javaw, true, ""}, {bigo, true, ""}}, nil, nil, config.TierCritical,
			"javaw.exe was started by BigoApp.exe (through javaw.exe), which has exited, an unsigned program"},
		{"exited launcher whose file is gone", javaw, "", []anc{{bigo, true, ""}}, nil, map[string]provenance.Result{bigo: gone}, config.TierCritical,
			"which has exited, a program ABA couldn't check any more (taken as unsigned) in your AppData folder"},
		{"exited signed launcher", javaw, "", []anc{{mcLaunch, true, ""}, {explorer, false, ""}}, nil, nil, config.TierWarn, "scripting runtime"},
		{"exited launcher you trusted", javaw, "", []anc{{bigo, true, ""}}, []config.IgnoreRule{{Path: bigo}}, nil, config.TierWarn, "scripting runtime"},
		// A rule pinned to its command line can't be checked once it's gone
		// (its PID may be someone else's, running that very command).
		{"exited launcher, a rule by command line", javaw, "", []anc{{bigo, true, bigo + " --tray"}}, []config.IgnoreRule{{Path: bigo, CommandLine: bigo + " --tray"}}, nil, config.TierCritical, "which has exited"},
		// pip's launcher gone: Python is still told to run its file.
		{"pip's launcher, exited", python, `"` + python + `" "` + blackExe + `" .`, []anc{{blackExe, true, ""}, {cmdExe, false, ""}}, nil, nil, config.TierWarn, "scripting runtime"},
		// A runtime on the way that has exited isn't asked for its command
		// line: its PID now runs something else.
		{"an exited runtime's PID isn't asked", python, "", []anc{{venvPy, true, `"` + venvPy + `" "` + blackExe + `"`}, {blackExe, true, ""}}, nil, nil, config.TierCritical,
			"started by black.exe (through python.exe), which has exited"},
		{"started by something unknown, exited", javaw, "", []anc{{"BigoApp.exe", true, ""}}, nil, nil, config.TierWarn, "scripting runtime"},
	}
	for _, tc := range cases {
		cmds := map[uint32]string{1000: tc.cmd}
		var chain []procinfo.Ancestor
		for i, a := range tc.chain {
			pid := uint32(1010 + 10*i)
			cmds[pid] = a.cmd
			chain = append(chain, procinfo.Ancestor{PID: pid, Image: a.image, CreateTime: int64(100 - i), Exited: a.exited})
		}
		c := &Classifier{Env: env, Ignore: tc.rules,
			CommandLine: func(pid uint32) string { return cmds[pid] },
			Ancestors: func(pid uint32) []procinfo.Ancestor {
				if pid == 1000 {
					return chain
				}
				return nil
			},
			Verify: func(img string) provenance.Result {
				if s, ok := tc.sigs[img]; ok {
					return s
				}
				return sigs[img]
			},
		}
		v := c.Final(tc.reader, 1000, Bait{ID: "chrome"}, sigs[tc.reader])
		if v.Tier != tc.tier || len(v.Reasons) == 0 || !strings.Contains(v.Reasons[0], tc.why) {
			t.Errorf("%s: got %s %q; want %s with %q", tc.name, v.Tier, v.Reasons, tc.tier, tc.why)
		}
		// A critical verdict about a launcher that has exited names it for
		// the alert (Verdict.ExitedStarter: exited-starter), as the record
		// has it; one about a running launcher, or none, doesn't.
		wantStarter := tc.tier == config.TierCritical && strings.Contains(v.Reasons[0], "which has exited")
		if s := v.ExitedStarter; (s != nil) != wantStarter {
			t.Errorf("%s: exited starter %+v", tc.name, s)
		} else if s != nil {
			found := false
			for _, a := range chain {
				if a.PID == s.PID && a.Image == s.Image && a.CreateTime == s.CreateTime && s.Exited && strings.Contains(v.Reasons[0], "by "+filepath.Base(a.Image)) {
					found = true
				}
			}
			if !found {
				t.Errorf("%s: exited starter %+v isn't the launcher on record", tc.name, s)
			}
		}
	}

	// What the engine looks past, freezing what started a reader.
	c := &Classifier{Env: env, Verify: func(img string) provenance.Result { return sigs[img] }}
	for img, want := range map[string]bool{javaw: true, cmdExe: true, venvPy: true, bigo: false, explorer: false, mcLaunch: false,
		`C:\Users\bob\AppData\Roaming\sys\cmd.exe`: false, `C:\Users\bob\scoop\shims\python.exe`: true} {
		if got := c.PassesOn(img); got != want {
			t.Errorf("PassesOn(%s) = %v", img, got)
		}
	}
}

// A coding agent is trusted by what each program up the chain is and was
// told to run (its command line): one that has exited can't be asked, its
// PID perhaps someone else's now, so it never vouches for a reader.
func TestAnExitedAgentVouchesForNothing(t *testing.T) {
	const (
		claude = `C:\Users\bob\.local\bin\claude.exe`
		psExe  = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
		pwsh   = `C:\Program Files\PowerShell\7\pwsh.exe`
		term   = `C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.21.3231.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe`
		expl   = `C:\Windows\explorer.exe`
	)
	sigs := map[string]provenance.Result{claude: {Signed: true, Valid: true, Signer: "Anthropic, PBC"}, psExe: ms, pwsh: ms, term: ms, expl: ms}
	cmds := map[uint32]string{1000: `powershell.exe -NoProfile -Command "Get-Content x"`, 1010: `claude`, 1020: `"` + pwsh + `"`}
	for _, exited := range []bool{false, true} {
		c := &Classifier{Env: env,
			CommandLine: func(pid uint32) string { return cmds[pid] },
			Ancestors: func(pid uint32) []procinfo.Ancestor {
				return []procinfo.Ancestor{{PID: 1010, Image: claude, CreateTime: 9, Exited: exited}, {PID: 1020, Image: pwsh, CreateTime: 8, Exited: exited},
					{PID: 1030, Image: term, CreateTime: 7}, {PID: 1040, Image: expl, CreateTime: 6}}
			},
			Verify:  func(img string) provenance.Result { return sigs[img] },
			Product: func(img string) string { return map[string]string{claude: "Claude Code"}[img] },
		}
		v := c.Final(psExe, 1000, Bait{ID: "chrome"}, ms)
		if (v.Agent == "Claude Code") == exited {
			t.Errorf("exited %v: agent %q %q", exited, v.Agent, v.Reasons)
		}
	}
}

// The real BigoApp (issue #101): its Java restarts itself as administrator
// through CMSTPLUA, a part of Windows that runs a program elevated without
// the prompt, so the elevated Java's parent is Windows' COM surrogate
// (dllhost.exe /Processid:{3E5FC7F9-…}) started by DcomLaunch, and nothing
// leads back to the fake app. Started that way, a runtime reading a bait is
// critical by itself; one from any other COM surrogate is judged as before.
func TestRuntimeStartedThroughAWayAroundTheAdminPrompt(t *testing.T) {
	const (
		javaw     = `C:\Users\Admin\AppData\Local\java\java\bin\javaw.exe`
		dllhost   = `C:\Windows\System32\dllhost.exe`
		dllhost32 = `C:\Windows\SysWOW64\dllhost.exe`
		elsewhere = `C:\Windows\dllhost.exe`
		svchost   = `C:\Windows\System32\svchost.exe`
		cmdExe    = `C:\Windows\System32\cmd.exe`
		mmc       = `C:\Windows\System32\mmc.exe`
		cmstplua  = `C:\Windows\system32\DllHost.exe /Processid:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}`
		fwcpllua  = `C:\Windows\system32\DllHost.exe /Processid:{6571503D-D0FB-4D98-BBC3-1FBB2B3F344E}`
		other     = `C:\Windows\system32\DllHost.exe /Processid:{AB8902B4-09CA-4BB6-B78D-A8F59079A8D5}`
	)
	oracle := provenance.Result{Signed: true, Valid: true, Signer: "Oracle America, Inc."}
	sigs := map[string]provenance.Result{javaw: oracle, dllhost: ms, dllhost32: ms, elsewhere: ms, svchost: ms, cmdExe: ms, mmc: ms}
	type anc struct {
		image, cmdline string
		exited         bool
	}
	cases := []struct {
		name   string
		reader string
		chain  []anc
		sigs   map[string]provenance.Result
		tier   config.Tier
		why    string
	}{
		{"surrogate still running", javaw, []anc{{dllhost, cmstplua, false}, {svchost, "", false}}, nil, config.TierCritical,
			"javaw.exe was started through CMSTPLUA, a part of Windows that malware uses to get administrator rights without the prompt (dllhost.exe /Processid:{3E5FC7F9-9A51-4367-9063-A120244FBEC7})"},
		{"surrogate exited (from the record)", javaw, []anc{{dllhost, cmstplua, true}, {svchost, "", false}}, nil, config.TierCritical, "through CMSTPLUA"},
		{"32-bit surrogate", javaw, []anc{{dllhost32, cmstplua, true}}, nil, config.TierCritical, "through CMSTPLUA"},
		{"through a console", javaw, []anc{{cmdExe, "", false}, {dllhost, fwcpllua, true}}, nil, config.TierCritical,
			"javaw.exe was started through FwCplLua (by way of cmd.exe), a part of Windows"},
		{"written in lower case", javaw, []anc{{dllhost, strings.ToLower(cmstplua), true}}, nil, config.TierCritical, "through CMSTPLUA"},
		// Any other component a surrogate hosts: as before.
		{"another component", javaw, []anc{{dllhost, other, false}, {svchost, "", false}}, nil, config.TierWarn, "scripting runtime"},
		// Its command line couldn't be read while it ran: nothing assumed.
		{"what it hosted isn't known", javaw, []anc{{dllhost, "", true}, {svchost, "", false}}, nil, config.TierWarn, "scripting runtime"},
		{"not where Windows keeps it", javaw, []anc{{elsewhere, cmstplua, true}}, nil, config.TierWarn, "scripting runtime"},
		{"not signed by Microsoft", javaw, []anc{{dllhost, cmstplua, true}}, map[string]provenance.Result{dllhost: {Signed: true, Valid: true, Signer: "Contoso"}}, config.TierWarn, "scripting runtime"},
		// What these start in normal use (the firewall's settings in mmc)
		// is a Windows program: judged as one, as before.
		{"what it starts in normal use", mmc, []anc{{dllhost, fwcpllua, false}}, nil, config.TierWarn, "part of Windows"},
	}
	for _, tc := range cases {
		var chain []procinfo.Ancestor
		for i, a := range tc.chain {
			chain = append(chain, procinfo.Ancestor{PID: uint32(1010 + 10*i), Image: a.image, CreateTime: int64(100 - i), Exited: a.exited, CmdLine: a.cmdline})
		}
		c := &Classifier{Env: env,
			CommandLine: func(uint32) string { return "" },
			Ancestors: func(pid uint32) []procinfo.Ancestor {
				if pid == 1000 {
					return chain
				}
				return nil
			},
			Verify: func(img string) provenance.Result {
				if s, ok := tc.sigs[img]; ok {
					return s
				}
				return sigs[img]
			},
		}
		v := c.Final(tc.reader, 1000, Bait{ID: "chrome"}, sigs[tc.reader])
		if v.Tier != tc.tier || len(v.Reasons) == 0 || !strings.Contains(v.Reasons[0], tc.why) {
			t.Errorf("%s: got %s %q; want %s with %q", tc.name, v.Tier, v.Reasons, tc.tier, tc.why)
		}
	}
	for img, want := range map[string]bool{dllhost: true, `C:\WINDOWS\SysWOW64\DLLHOST.EXE`: true, javaw: false, "": false} {
		if Surrogate(img) != want {
			t.Errorf("Surrogate(%q) = %v", img, !want)
		}
	}
}
