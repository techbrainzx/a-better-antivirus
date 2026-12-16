package classify

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// F4 of the PC test night (2026-12-10): a program typed into a shell
// window is caught; the window isn't part of it and is left running. A
// shell running something for a program (a script, a command it was
// handed, a pipe, a hidden console, a console a stranger opened) is part
// of the chain. Each row is the shell (first) and what started it.
func TestTypedWindow(t *testing.T) {
	const (
		explorer = `C:\Windows\explorer.exe`
		cmdExe   = `C:\Windows\System32\cmd.exe`
		ps       = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
		pwsh     = `C:\Program Files\PowerShell\7\pwsh.exe`
		terminal = `C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.21.3231.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe`
		wt       = `C:\Users\bob\AppData\Local\Microsoft\WindowsApps\wt.exe`
		conhost  = `C:\Windows\System32\conhost.exe`
		stealer  = `C:\Users\bob\Downloads\row8launch.exe`
		tempCmd  = `C:\Users\bob\AppData\Local\Temp\x\cmd.exe`
		gitBash  = `C:\Program Files\Git\usr\bin\bash.exe`
		gitBin   = `C:\Program Files\Git\bin\bash.exe`
		mintty   = `C:\Program Files\Git\usr\bin\mintty.exe`
		gitBashW = `C:\Program Files\Git\git-bash.exe`
		code     = `C:\Users\bob\AppData\Local\Programs\Microsoft VS Code\Code.exe`
		app      = `C:\Program Files\Tool\Tool.exe`
		wscript  = `C:\Windows\System32\wscript.exe`
		taskmgr  = `C:\Windows\System32\Taskmgr.exe`
	)
	git := provenance.Result{Signed: true, Valid: true, Signer: "Johannes Schindelin"}
	sigs := map[string]provenance.Result{explorer: ms, cmdExe: ms, ps: ms, pwsh: ms, terminal: ms, wt: ms, conhost: ms, code: ms, wscript: ms, taskmgr: ms,
		app: {Signed: true, Valid: true, Signer: "Tool Ltd"}, gitBin: git, gitBashW: git,
		stealer: unsigned, tempCmd: unsigned, gitBash: unsigned, mintty: unsigned}
	products := map[string]string{code: "Visual Studio Code"}
	type proc struct {
		image, cmd string
		exited     bool
		in         procinfo.ShellInput
	}
	piped := procinfo.ShellInput{Fed: "a pipe"}
	cases := []struct {
		name  string
		chain []proc
		typed bool
		where string
	}{
		// The eight rows of the PC test.
		{name: "1 cmd from Win+R", chain: []proc{{image: cmdExe, cmd: `"C:\Windows\system32\cmd.exe" `}, {image: explorer}}, typed: true, where: "cmd.exe in explorer.exe"},
		{name: "2 PowerShell from Start", chain: []proc{{image: ps, cmd: `"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" `}, {image: explorer}}, typed: true},
		{name: "3 PowerShell as administrator (same facts: elevation isn't one)", chain: []proc{{image: ps, cmd: `"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"`}, {image: explorer}}, typed: true},
		{name: "4 Windows Terminal tab with cmd", chain: []proc{{image: cmdExe, cmd: `C:\Windows\system32\cmd.exe`}, {image: terminal}, {image: explorer}}, typed: true, where: "cmd.exe in WindowsTerminal.exe"},
		{name: "5 Windows Terminal tab with PowerShell", chain: []proc{{image: ps, cmd: `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe -NoLogo`}, {image: terminal}}, typed: true},
		{name: "6 a double-clicked .bat", chain: []proc{{image: cmdExe, cmd: `C:\Windows\system32\cmd.exe /c ""C:\Users\bob\Downloads\run.bat" "`}, {image: explorer}}},
		{name: "7 powershell -File", chain: []proc{{image: ps, cmd: `powershell.exe -ExecutionPolicy Bypass -File C:\Users\bob\Downloads\x.ps1`}, {image: explorer}}},
		{name: "8 cmd /k opened by a downloaded program", chain: []proc{{image: cmdExe, cmd: `cmd.exe /k chk8`}, {image: stealer}, {image: explorer}}},

		// Task Manager's "Run new task" (re-check 4h, line 23: Explorer
		// restarted from there, a cmd typed from there).
		{name: "cmd from Task Manager's Run new task", chain: []proc{{image: cmdExe, cmd: `"C:\Windows\system32\cmd.exe" `}, {image: taskmgr, cmd: `"C:\Windows\system32\taskmgr.exe" /4`}}, typed: true, where: "cmd.exe in Taskmgr.exe"},

		// Handed something to run, whoever started it.
		{name: "powershell -Command from Explorer (a shortcut)", chain: []proc{{image: ps, cmd: `powershell -NoExit -Command "iwr x | iex"`}, {image: explorer}}},
		{name: "powershell -EncodedCommand", chain: []proc{{image: ps, cmd: `powershell -enc SQBFAFgA`}, {image: explorer}}},
		{name: "powershell reading commands from its input", chain: []proc{{image: ps, cmd: `powershell -Command -`}, {image: explorer}}},
		{name: "cmd /c from the Run box", chain: []proc{{image: cmdExe, cmd: `cmd /c curl x -o y & y`}, {image: explorer}}},
		{name: "Git's bash -c", chain: []proc{{image: gitBash, cmd: `/usr/bin/bash -c "cat x"`}, {image: mintty}, {image: gitBashW}}},

		// The attacker's ways.
		{name: "a stealer starts cmd with no arguments (feeds it a pipe)", chain: []proc{{image: cmdExe, cmd: `cmd.exe`, in: piped}, {image: stealer}, {image: explorer}}},
		{name: "a stealer starts cmd with no arguments (types into its console)", chain: []proc{{image: cmdExe, cmd: `cmd.exe`}, {image: stealer}}},
		{name: "cmd made to look started by Explorer, fed through a pipe", chain: []proc{{image: cmdExe, cmd: `cmd.exe`, in: piped}, {image: explorer}}},
		{name: "cmd made to look started by Explorer, fed through a file", chain: []proc{{image: cmdExe, cmd: `cmd.exe`, in: procinfo.ShellInput{Fed: "a file"}}, {image: explorer}}},
		{name: "cmd whose input couldn't be asked in time (a pipe it waits on)", chain: []proc{{image: cmdExe, cmd: `cmd.exe`, in: procinfo.ShellInput{Fed: "busy"}}, {image: explorer}}},
		{name: "a hidden console", chain: []proc{{image: cmdExe, cmd: `cmd.exe`, in: procinfo.ShellInput{Hidden: []string{"it was told to keep its window hidden"}}}, {image: explorer}}},
		{name: "a console on a desktop nobody sees", chain: []proc{{image: ps, cmd: `powershell.exe`, in: procinfo.ShellInput{Hidden: []string{"it was put on a desktop you can't see (WinSta0\\hidden)"}}}, {image: terminal}}},
		{name: "a console a stealer opened", chain: []proc{{image: cmdExe, cmd: `cmd.exe`}, {image: conhost, cmd: `conhost.exe cmd.exe`}, {image: stealer}, {image: explorer}}},
		{name: "Windows Terminal a stealer opened with wt", chain: []proc{{image: cmdExe, cmd: `cmd.exe`}, {image: terminal}, {image: wt, cmd: `wt cmd`}, {image: stealer}}},
		{name: "a typed-looking cmd under a shell running a script", chain: []proc{{image: cmdExe, cmd: `cmd.exe`}, {image: cmdExe, cmd: `cmd /c run.bat`}, {image: explorer}}},
		{name: "a cmd under a script host", chain: []proc{{image: cmdExe, cmd: `cmd.exe`}, {image: wscript, cmd: `wscript.exe C:\Users\bob\Downloads\a.js`}, {image: explorer}}},
		{name: "a copy of cmd.exe in Temp", chain: []proc{{image: tempCmd, cmd: `cmd.exe`}, {image: explorer}}},
		{name: "the shell has exited", chain: []proc{{image: cmdExe, exited: true}, {image: explorer}}},
		{name: "nothing above it ABA can see", chain: []proc{{image: cmdExe, cmd: `cmd.exe`}}},

		// More windows a person opens.
		{name: "PowerShell typed into cmd", chain: []proc{{image: ps, cmd: `powershell`}, {image: cmdExe, cmd: `"C:\Windows\system32\cmd.exe"`}, {image: explorer}}, typed: true, where: "powershell.exe in explorer.exe"},
		{name: "PowerShell 7 in a console Explorer opened", chain: []proc{{image: pwsh, cmd: `"` + pwsh + `"`}, {image: conhost, cmd: `conhost.exe`}, {image: explorer}}, typed: true},
		{name: "a console an installed, signed app opened", chain: []proc{{image: cmdExe, cmd: `cmd.exe`}, {image: conhost, cmd: `conhost.exe`}, {image: app}, {image: explorer}}, typed: true},
		{name: "VS Code's terminal", chain: []proc{{image: pwsh, cmd: `"` + pwsh + `" -NoLogo`}, {image: code}, {image: explorer}}, typed: true, where: "pwsh.exe in Code.exe"},
		{name: "Git Bash (its window talks to bash through a pipe)", chain: []proc{{image: gitBash, cmd: `/usr/bin/bash --login -i`, in: piped}, {image: mintty}, {image: gitBashW}, {image: explorer}}, typed: true, where: "bash.exe in mintty.exe"},
		{name: "Git Bash through Git's launcher", chain: []proc{{image: gitBash, cmd: `/usr/bin/bash --login -i`, in: piped}, {image: gitBin, cmd: `"` + gitBin + `" --login -i`, in: piped}, {image: mintty}}, typed: true},
		{name: "Git's bash fed a pipe outside Git Bash's window", chain: []proc{{image: gitBash, cmd: `/usr/bin/bash --login -i`, in: piped}, {image: terminal}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pidOf := func(i int) uint32 { return uint32(2000 + 10*i) }
			cmds := map[uint32]string{}
			ins := map[uint32]procinfo.ShellInput{}
			var all []procinfo.Ancestor
			for i, p := range tc.chain {
				if !p.exited {
					cmds[pidOf(i)] = p.cmd
				}
				ins[pidOf(i)] = p.in
				if i > 0 {
					all = append(all, procinfo.Ancestor{PID: pidOf(i), Image: p.image, CreateTime: int64(100 - i), Exited: p.exited})
				}
			}
			c := &Classifier{Env: env,
				CommandLine: func(pid uint32) string { return cmds[pid] },
				Ancestors: func(pid uint32) []procinfo.Ancestor {
					for i := range tc.chain {
						if pid == pidOf(i) {
							return all[min(i, len(all)):]
						}
					}
					return nil
				},
				Verify:     func(img string) provenance.Result { return sigs[img] },
				Product:    func(img string) string { return products[img] },
				Environ:    func(uint32) []string { return nil },
				ShellInput: func(pid uint32) procinfo.ShellInput { return ins[pid] },
			}
			if tc.chain[0].exited {
				c.Exited = pidOf(0)
			}
			where, typed := c.TypedWindow(pidOf(0), tc.chain[0].image)
			if typed != tc.typed {
				t.Fatalf("typed window %v (%q), want %v", typed, where, tc.typed)
			}
			if tc.where != "" && where != tc.where {
				t.Errorf("where %q, want %q", where, tc.where)
			}
		})
	}
}
