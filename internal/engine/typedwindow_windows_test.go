package engine

import (
	"fmt"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// shellFake is fakeOps that also says where a shell takes its commands
// from (the service's ShellInput).
type shellFake struct {
	*fakeOps
	ins map[uint32]procinfo.ShellInput
}

func (s *shellFake) ShellInput(pid uint32) procinfo.ShellInput { return s.ins[pid] }

// F4 of the PC test night (2026-12-10), the eight rows and the attacker's
// ways, through the catch: the program typed into a shell window is
// frozen, the window is left running (never on record as frozen, so
// "Kill it", "Not mine" and letting go can't touch it); a shell running
// something for a program is frozen with it, as before.
func TestTypedShellWindowLeftRunning(t *testing.T) {
	const (
		explorer = `C:\Windows\explorer.exe`
		cmdExe   = `C:\Windows\System32\cmd.exe`
		ps       = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
		terminal = `C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.21.3231.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe`
		launcher = `C:\Users\bob\Downloads\row8launch.exe`
		reader   = `C:\Users\bob\Downloads\chk1.exe`
	)
	ms := provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Corporation"}
	const readerPID, shellPID, aboveShell, top = 5300, 5100, 5050, 5000
	cases := []struct {
		name      string
		shell     string
		cmd       string
		elevated  bool
		in        procinfo.ShellInput
		above     []procinfo.Ancestor // what started the shell
		left      bool                // the shell is left running
		alsoFroze string              // and this was frozen with it
	}{
		{name: "1 cmd from Win+R", shell: cmdExe, cmd: `"C:\Windows\system32\cmd.exe" `, above: []procinfo.Ancestor{{PID: top, Image: explorer}}, left: true},
		{name: "2 PowerShell from Start", shell: ps, cmd: `"` + ps + `" `, above: []procinfo.Ancestor{{PID: top, Image: explorer}}, left: true},
		{name: "3 PowerShell as administrator", shell: ps, cmd: `"` + ps + `"`, elevated: true, above: []procinfo.Ancestor{{PID: top, Image: explorer}}, left: true},
		{name: "4 Windows Terminal tab with cmd", shell: cmdExe, cmd: `C:\Windows\system32\cmd.exe`, above: []procinfo.Ancestor{{PID: aboveShell, Image: terminal}, {PID: top, Image: explorer}}, left: true},
		{name: "5 Windows Terminal tab with PowerShell", shell: ps, cmd: `powershell.exe -NoLogo`, above: []procinfo.Ancestor{{PID: aboveShell, Image: terminal}, {PID: top, Image: explorer}}, left: true},
		{name: "6 a double-clicked .bat", shell: cmdExe, cmd: `C:\Windows\system32\cmd.exe /c ""C:\Users\bob\Downloads\run.bat" "`, above: []procinfo.Ancestor{{PID: top, Image: explorer}}},
		{name: "7 powershell -File", shell: ps, cmd: `powershell.exe -File C:\Users\bob\Downloads\x.ps1`, above: []procinfo.Ancestor{{PID: top, Image: explorer}}},
		{name: "8 cmd /k from a downloaded program", shell: cmdExe, cmd: `cmd.exe /k chk8`, above: []procinfo.Ancestor{{PID: aboveShell, Image: launcher}, {PID: top, Image: explorer}}, alsoFroze: "row8launch.exe"},
		{name: "cmd made to look started by Explorer, fed a pipe", shell: cmdExe, cmd: `cmd.exe`, in: procinfo.ShellInput{Fed: "a pipe"}, above: []procinfo.Ancestor{{PID: top, Image: explorer}}},
		{name: "a hidden console", shell: cmdExe, cmd: `cmd.exe`, in: procinfo.ShellInput{Hidden: []string{"it was told to keep its window hidden"}}, above: []procinfo.Ancestor{{PID: top, Image: explorer}}},
		{name: "cmd a downloaded program started with no arguments", shell: cmdExe, cmd: `cmd.exe`, above: []procinfo.Ancestor{{PID: aboveShell, Image: launcher}, {PID: top, Image: explorer}}, alsoFroze: "row8launch.exe"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base, _ := setup("balanced")
			f := base.Ops.(*fakeOps)
			ops := &shellFake{fakeOps: f, ins: map[uint32]procinfo.ShellInput{shellPID: tc.in}}
			e := New(ops, 999)
			st := config.NewState()
			st.Baits["aws"] = &config.BaitState{ID: "aws", Name: "aws data", Files: []config.BaitFile{{Path: awsBait, Audit: true}}}
			e.Configure(base.cfg, st)
			var logs []string
			f.logf = func(format string, a ...any) { logs = append(logs, fmt.Sprintf(format, a...)) }
			for _, img := range []string{explorer, cmdExe, ps, terminal} {
				f.sigs[img] = ms
			}
			f.images[readerPID], f.images[shellPID] = reader, tc.shell
			f.cmdlines[shellPID] = tc.cmd
			f.elevated[shellPID] = tc.elevated
			for _, a := range tc.above {
				f.images[a.PID] = a.Image
			}
			f.parents[readerPID] = append([]procinfo.Ancestor{{PID: shellPID, Image: tc.shell, CreateTime: 1}}, tc.above...)
			f.parents[shellPID] = tc.above
			for i, a := range tc.above {
				f.parents[a.PID] = tc.above[i+1:]
			}

			e.HandleAccess(ev(readerPID, reader, awsBait, 1))
			a := only(f)
			if a == nil || a.Tier != config.TierCritical || !a.Did(config.ActionFreeze) {
				t.Fatalf("alert: %+v", a)
			}
			if !hasPID(f.suspended, readerPID) {
				t.Fatalf("the program wasn't frozen: %v", f.suspended)
			}
			shellFrozen := hasPID(f.suspended, shellPID)
			onRecord := false
			for _, fr := range f.state.Frozen {
				onRecord = onRecord || fr.PID == shellPID
			}
			acts := fmt.Sprint(a.Actions)
			if tc.left {
				if shellFrozen || onRecord {
					t.Fatalf("the shell window was frozen (suspended %v, on record %v)", f.suspended, onRecord)
				}
				if a.TypedWindow == nil || a.TypedWindow.PID != shellPID || !strings.EqualFold(a.TypedWindow.Shell, tc.shell[strings.LastIndex(tc.shell, `\`)+1:]) {
					t.Errorf("typed window %+v", a.TypedWindow)
				}
				if strings.Contains(acts, "with it") {
					t.Errorf("the alert still lists something with it: %s", acts)
				}
				if p := a.Process; p != nil && p.Hosted != nil && p.Hosted.ByPID == shellPID {
					t.Errorf("Not mine would end the shell: %+v", p.Hosted)
				}
				if !strings.Contains(strings.Join(logs, "\n"), "left running: a window you typed the command into") {
					t.Errorf("no log line for the shell: %q", logs)
				}
				return
			}
			if !shellFrozen || !onRecord {
				t.Fatalf("the shell running something for it wasn't frozen with it: suspended %v", f.suspended)
			}
			if a.TypedWindow != nil {
				t.Errorf("typed window %+v", a.TypedWindow)
			}
			if !strings.Contains(acts, "with it: "+tc.shell[strings.LastIndex(tc.shell, `\`)+1:]) {
				t.Errorf("the alert doesn't name the shell with it: %s", acts)
			}
			if tc.alsoFroze != "" && !strings.Contains(acts, tc.alsoFroze) {
				t.Errorf("the alert doesn't name %s: %s", tc.alsoFroze, acts)
			}
			if !strings.Contains(strings.Join(logs, "\n"), "frozen with it: critical itself") {
				t.Errorf("no log line for the shell: %q", logs)
			}
		})
	}
}
