package engine

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/hosted"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// A Windows tool (xcopy, certutil, curl.exe…) is named by the script that
// ran it; one typed into a cmd or PowerShell window never is.
func TestScriptUpChain(t *testing.T) {
	const (
		cmd = `C:\Windows\System32\cmd.exe`
		ps  = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
		wsh = `C:\Windows\System32\wscript.exe`
		py  = `C:\Users\u\AppData\Local\Programs\Python\Python312\python.exe`
		exp = `C:\Windows\explorer.exe`
		wt  = `C:\Program Files\WindowsApps\Microsoft.WindowsTerminal\WindowsTerminal.exe`
		dl  = `C:\Users\u\Downloads`
	)
	type anc struct {
		image, cmd string
		exited     bool
	}
	for _, c := range []struct {
		name  string
		chain []anc
		want  string
		by    int // index in chain
	}{
		{"xcopy from a double-clicked .bat", []anc{{cmd, `C:\Windows\system32\cmd.exe /c ""` + dl + `\grab.bat" "`, false}, {exp, exp, false}}, dl + `\grab.bat`, 0},
		{"certutil from a .ps1 through cmd /c", []anc{{cmd, `cmd /c certutil -encode a b`, false}, {ps, `powershell -ep bypass -File ` + dl + `\s.ps1`, false}}, dl + `\s.ps1`, 1},
		{"robocopy from PowerShell -Command run by a .vbs", []anc{{ps, `powershell -c "robocopy a b"`, false}, {wsh, `wscript ` + dl + `\x.vbs`, false}}, dl + `\x.vbs`, 1},
		{"curl.exe from python", []anc{{py, `python ` + dl + `\steal.py`, false}}, dl + `\steal.py`, 0},
		{"xcopy typed in a cmd window", []anc{{cmd, `"C:\Windows\system32\cmd.exe" `, false}, {wt, wt, false}}, "", 0},
		{"robocopy typed in PowerShell", []anc{{ps, `"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo`, false}, {wt, wt, false}}, "", 0},
		{"cmd /c typed in PowerShell", []anc{{cmd, `cmd /c xcopy a b`, false}, {ps, `powershell`, false}, {wsh, `wscript ` + dl + `\x.vbs`, false}}, "", 0},
		{"started by Explorer", []anc{{exp, exp, false}}, "", 0},
		{"its launcher has exited", []anc{{cmd, ``, true}, {exp, exp, false}}, "", 0},
		// R5 on Windows, run 1 the slow way: a scheduled task's PowerShell ran the backup script, which ran
		// robocopy; both had finished before ABA looked. ABA's record kept the task's command line.
		{"robocopy from a task's .ps1, PowerShell finished too", []anc{{ps, `powershell.exe -NoProfile -ExecutionPolicy Bypass -File ` + dl + `\t-DocsBackup.ps1`, true}}, dl + `\t-DocsBackup.ps1`, 0},
		// Unquoted program paths with blanks (CreateProcess starts them), a script path with blanks in quotes.
		{"robocopy from a task's pwsh 7, its path unquoted, the script's quoted", []anc{{`C:\Program Files\PowerShell\7\pwsh.exe`,
			`C:\Program Files\PowerShell\7\pwsh.exe -NoProfile -File "C:\Users\jake\My Scripts\backup.ps1"`, true}}, `C:\Users\jake\My Scripts\backup.ps1`, 0},
		{"robocopy from cmd /c nesting a quoted script with blanks", []anc{{cmd, `C:\Windows\system32\cmd.exe /c ""C:\Users\jake\My Scripts\backup.bat" nightly"`, false}, {exp, exp, false}},
			`C:\Users\jake\My Scripts\backup.bat`, 0},
		{"python with code, not a script", []anc{{py, `python -c "import os"`, false}, {cmd, `cmd /c ` + dl + `\g.bat`, false}}, "", 0},
		{"too far up", []anc{{cmd, `cmd /c a`, false}, {cmd, `cmd /c b`, false}, {cmd, `cmd /c c`, false}, {cmd, `cmd /c d`, false}, {cmd, `cmd /c ` + dl + `\g.bat`, false}}, "", 0},
	} {
		var chain []procinfo.Ancestor
		cmds := map[uint32]string{}
		for i, a := range c.chain {
			pid := uint32(100 + i)
			anc := procinfo.Ancestor{PID: pid, Image: a.image, CreateTime: int64(pid), Exited: a.exited}
			if a.exited {
				anc.CmdLine = a.cmd // (kept by the record: a scheduled task's program)
			}
			chain = append(chain, anc)
			cmds[pid] = a.cmd
		}
		tg, by := scriptUpChain(chain, func(a procinfo.Ancestor) string { return cmds[a.PID] },
			func(img, cl string, a procinfo.Ancestor) *hosted.Target {
				return hosted.Find(img, cl, hosted.Env{WinDir: `C:\Windows`, Cwd: dl})
			})
		got := ""
		if tg != nil {
			got = tg.Path
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
			continue
		}
		if c.want != "" && (by.PID != uint32(100+c.by) || by.CmdLine != c.chain[c.by].cmd) {
			t.Errorf("%s: by %+v", c.name, by)
		}
	}
}
