package classify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Commands an AI agent runs through Git for Windows' bash last
// milliseconds: by the time Windows' event log reports the read, the bash
// that did it has exited. Its chain then comes from ABA's record of process
// starts (Classifier.Exited and Ancestors, as the engine sets them), and
// Git's bash and tools, unsigned in Program Files, count as Git's own. The
// owner's case (v0.12.3): T3 Code had Git's bash search the home folder,
// and got a critical "Possible stealer" alert and a block on Git's bash.
//
// Typed at a terminal, Git's or Windows' tools are a warning; the shell
// you type into isn't (what's pasted runs inside it). Git's tools started
// by something nobody vouches for are critical, as a runtime is.
func TestExitedReadersAndGitTools(t *testing.T) {
	const (
		t3       = `C:\Users\bob\AppData\Local\Programs\T3 Code (Beta)\T3 Code (Beta).exe`
		explorer = `C:\Windows\explorer.exe`
		cmdExe   = `C:\Windows\System32\cmd.exe`
		pwshExe  = `C:\Program Files\PowerShell\7\pwsh.exe`
		findstr  = `C:\Windows\System32\findstr.exe`
		terminal = `C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.21.3231.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe`
		gitBash  = `C:\Program Files\Git\usr\bin\bash.exe`
		gitBin   = `C:\Program Files\Git\bin\bash.exe` // Git's own launcher (signed)
		gitCat   = `C:\Program Files\Git\usr\bin\cat.exe`
		gitGrep  = `C:\Program Files\Git\usr\bin\grep.exe`
		mintty   = `C:\Program Files\Git\usr\bin\mintty.exe`
		gitBashW = `C:\Program Files\Git\git-bash.exe`
		node     = `C:\Program Files\nodejs\node.exe`
		stealer  = `C:\Users\bob\AppData\Local\Temp\x\stealer.exe`
		app      = `C:\Program Files\Tool\Tool.exe`
		copyBash = `C:\Users\bob\AppData\Local\Temp\x\bash.exe`
		conhost  = `C:\Windows\System32\conhost.exe`
		wt       = `C:\Users\bob\AppData\Local\Microsoft\WindowsApps\wt.exe`
	)
	git := provenance.Result{Signed: true, Valid: true, Signer: "Johannes Schindelin"}
	sigs := map[string]provenance.Result{
		t3: {Signed: true, Valid: true, Signer: "T3 Tools Inc"}, explorer: ms, cmdExe: ms, pwshExe: ms, findstr: ms, terminal: ms, conhost: ms, wt: ms,
		gitBin: git, gitBashW: git, node: {Signed: true, Valid: true, Signer: "OpenJS Foundation"}, app: {Signed: true, Valid: true, Signer: "Tool Ltd"},
		// Git's usr\bin programs carry no signature (as on the owner's PC).
		gitBash: unsigned, gitCat: unsigned, gitGrep: unsigned, mintty: unsigned, stealer: unsigned, copyBash: unsigned,
	}
	products := map[string]string{t3: "T3 Code (Beta)"}
	type proc struct {
		image, cmd string
		exited     bool
	}
	t3Main := proc{image: t3, cmd: `"` + t3 + `"`}
	t3Server := proc{image: t3, cmd: `"` + t3 + `" "C:\Users\bob\AppData\Local\Programs\T3 Code (Beta)\resources\app.asar\server.js"`}
	cases := []struct {
		name    string
		chain   []proc // the reader first, then what started it
		lineage bool   // what started an exited reader is in ABA's record (else it can't be seen)
		tier    config.Tier
		noStop  bool
		agent   string
		sweeps  bool
		why     string
	}{
		{name: "T3 Code's bash, exited, chain from the record",
			chain:   []proc{{image: gitBash, exited: true}, t3Server, t3Main, {image: explorer}},
			lineage: true, tier: config.TierInfo, noStop: true, agent: "T3 Code", sweeps: true, why: "started by T3 Code"},
		{name: "T3 Code -> cmd -> bash, both exited",
			chain:   []proc{{image: gitBash, exited: true}, {image: cmdExe, exited: true}, t3Server, t3Main, {image: explorer}},
			lineage: true, tier: config.TierInfo, noStop: true, agent: "T3 Code", sweeps: true},
		{name: "T3 Code -> node -> bash: a project's script runtime on the way",
			chain:   []proc{{image: gitBash, exited: true}, {image: node, exited: true}, t3Server, t3Main, {image: explorer}},
			lineage: true, tier: config.TierCritical, why: "script host"},
		{name: "T3 Code's bash, exited, nothing on record (as before)",
			chain: []proc{{image: gitBash, exited: true}, t3Server, t3Main, {image: explorer}},
			tier:  config.TierCritical, why: "script host"},
		{name: "T3 Code's bash, still running, handed a command",
			chain: []proc{{image: gitBash, cmd: `"` + gitBash + `" -c "grep -r key ~"`}, t3Server, t3Main, {image: explorer}},
			tier:  config.TierInfo, noStop: true, agent: "T3 Code", sweeps: true},
		{name: "a copy of Git's bash in Temp, from T3 Code",
			chain: []proc{{image: copyBash, cmd: `bash -c "cat x"`}, t3Server, t3Main, {image: explorer}},
			tier:  config.TierCritical},

		// Git's tools by what started them.
		{name: "Git's cat, run by a script a stealer in Temp started",
			chain: []proc{{image: gitCat, cmd: `cat x`}, {image: cmdExe, cmd: `cmd /c run.bat`}, {image: stealer}, {image: explorer}},
			tier:  config.TierCritical, why: "stealer.exe"},
		{name: "Git's cat, exited, the stealer's cmd exited too, from the record",
			chain:   []proc{{image: gitCat, exited: true}, {image: cmdExe, exited: true}, {image: stealer}, {image: explorer}},
			lineage: true, tier: config.TierCritical, why: "stealer.exe"},
		{name: "Git's bash run by a stealer that has exited",
			chain:   []proc{{image: gitBash, exited: true}, {image: stealer, exited: true}},
			lineage: true, tier: config.TierCritical, why: "stealer.exe"},
		{name: "Git's cat run by an installed, signed app",
			chain: []proc{{image: gitCat, cmd: `cat x`}, {image: cmdExe, cmd: `cmd /c "cat x"`}, {image: app}, {image: explorer}},
			tier:  config.TierWarn, why: "Program Files"},

		// Typed at a terminal.
		{name: "Git's grep typed in Git Bash",
			chain: []proc{{image: gitGrep, cmd: `grep -r key /c/Users/bob`}, {image: gitBash, cmd: `/usr/bin/bash --login -i`}, {image: mintty}, {image: gitBashW}, {image: explorer}},
			tier:  config.TierWarn, why: "run from a terminal (bash.exe in mintty.exe)"},
		{name: "Git's cat typed in Git Bash in Windows Terminal, exited",
			chain:   []proc{{image: gitCat, exited: true}, {image: gitBash, cmd: `"` + gitBash + `" -i -l`}, {image: gitBin, cmd: `"` + gitBin + `" -i -l`}, {image: terminal}},
			lineage: true, tier: config.TierWarn, why: "run from a terminal"},
		{name: "findstr typed in cmd",
			chain: []proc{{image: findstr, cmd: `findstr key x`}, {image: cmdExe, cmd: `"C:\Windows\System32\cmd.exe"`}, {image: terminal}},
			tier:  config.TierWarn, why: "run from a terminal (cmd.exe in WindowsTerminal.exe)"},
		{name: "the shell you type into reading itself (what's pasted runs in it)",
			chain: []proc{{image: pwshExe, cmd: `"` + pwshExe + `"`}, {image: terminal}},
			tier:  config.TierCritical, why: "script host"},
		{name: "Git's bash typed into, reading itself",
			chain: []proc{{image: gitBash, cmd: `/usr/bin/bash --login -i`}, {image: mintty}, {image: gitBashW}},
			tier:  config.TierCritical, why: "script host"},
		{name: "findstr typed in cmd in a console Explorer opened",
			chain: []proc{{image: findstr, cmd: `findstr key x`}, {image: cmdExe, cmd: `"C:\Windows\System32\cmd.exe"`}, {image: conhost, cmd: `conhost.exe`}, {image: explorer}},
			tier:  config.TierWarn, why: "run from a terminal (cmd.exe in conhost.exe)"},
		{name: "findstr typed in Windows Terminal started through wt.exe from Explorer",
			chain: []proc{{image: findstr, cmd: `findstr key x`}, {image: cmdExe, cmd: `"C:\Windows\System32\cmd.exe"`}, {image: terminal}, {image: wt, cmd: `wt`}, {image: explorer}},
			tier:  config.TierWarn, why: "run from a terminal (cmd.exe in WindowsTerminal.exe)"},
		{name: "findstr typed in a console an installed, signed app opened",
			chain: []proc{{image: findstr, cmd: `findstr key x`}, {image: cmdExe, cmd: `"C:\Windows\System32\cmd.exe"`}, {image: conhost, cmd: `conhost.exe`}, {image: app}, {image: explorer}},
			tier:  config.TierWarn, why: "run from a terminal (cmd.exe in conhost.exe)"},
		{name: "findstr typed in cmd in a console a stealer opened",
			chain: []proc{{image: findstr, cmd: `findstr key x`}, {image: cmdExe, cmd: `"C:\Windows\System32\cmd.exe"`}, {image: conhost, cmd: `conhost.exe`}, {image: stealer}, {image: explorer}},
			tier:  config.TierCritical, why: "stealer.exe"},
		{name: "findstr typed in Windows Terminal a stealer opened through wt.exe",
			chain: []proc{{image: findstr, cmd: `findstr key x`}, {image: cmdExe, cmd: `"C:\Windows\System32\cmd.exe"`}, {image: terminal}, {image: wt, cmd: `wt`}, {image: stealer}, {image: explorer}},
			tier:  config.TierCritical, why: "stealer.exe"},
		{name: "Git's cat typed in Git Bash a stealer opened in a console",
			chain: []proc{{image: gitCat, cmd: `cat x`}, {image: gitBash, cmd: `/usr/bin/bash --login -i`}, {image: conhost, cmd: `conhost.exe`}, {image: stealer}},
			tier:  config.TierCritical, why: "stealer.exe"},
		{name: "a shell a stealer opened, not a terminal",
			chain: []proc{{image: findstr, cmd: `findstr key x`}, {image: cmdExe, cmd: `"C:\Windows\System32\cmd.exe"`}, {image: stealer}},
			tier:  config.TierCritical},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pidOf := func(i int) uint32 { return uint32(1000 + 10*i) }
			cmds := map[uint32]string{}
			var all []procinfo.Ancestor
			for i, p := range tc.chain {
				if !p.exited {
					cmds[pidOf(i)] = p.cmd
				}
				if i > 0 {
					all = append(all, procinfo.Ancestor{PID: pidOf(i), Image: p.image, CreateTime: int64(100 - i), Exited: p.exited})
				}
			}
			reader := tc.chain[0]
			c := &Classifier{Env: env,
				CommandLine: func(pid uint32) string { return cmds[pid] },
				Ancestors: func(pid uint32) []procinfo.Ancestor {
					for i := range tc.chain {
						if pid == pidOf(i) {
							if i == 0 && reader.exited && !tc.lineage {
								return nil // (gone, and not on record)
							}
							return all[min(i, len(all)):]
						}
					}
					return nil
				},
				Verify:  func(img string) provenance.Result { return sigs[img] },
				Product: func(img string) string { return products[img] },
				Environ: func(uint32) []string { return nil },
			}
			if reader.exited {
				c.Exited = pidOf(0)
			}
			v := c.Final(reader.image, pidOf(0), Bait{ID: "home-passwords"}, sigs[reader.image])
			sweeps := c.SweepExempt(reader.image, pidOf(0), nil)
			if v.Tier != tc.tier || v.NoStop != tc.noStop || v.Agent != tc.agent || sweeps != tc.sweeps {
				t.Errorf("tier %s noStop %v agent %q sweeps %v, want %s %v %q %v: %q", v.Tier, v.NoStop, v.Agent, sweeps, tc.tier, tc.noStop, tc.agent, tc.sweeps, v.Reasons)
			}
			if tc.why != "" && (len(v.Reasons) == 0 || !strings.Contains(v.Reasons[0], tc.why)) {
				t.Errorf("reason %q doesn't say %q", v.Reasons, tc.why)
			}
			if reader.exited && tc.lineage && tc.noStop && !strings.Contains(strings.Join(v.Reasons, " "), "had finished before ABA looked") {
				t.Errorf("doesn't say it had exited: %q", v.Reasons)
			}
		})
	}
}

// Only Git's own bash and tools, in Program Files, look at a file before
// reading it in the way the instant path has to make up for.
func TestLooksFirst(t *testing.T) {
	c := &Classifier{Env: env}
	for img, want := range map[string]bool{
		`C:\Program Files\Git\usr\bin\bash.exe`:               true,
		`C:\Program Files\Git\usr\bin\cat.exe`:                true,
		`C:\Program Files (x86)\Git\usr\bin\grep.exe`:         true,
		`C:\Users\bob\AppData\Local\Temp\git\usr\bin\cat.exe`: false,
		`C:\Program Files\Git\bin\bash.exe`:                   false,
		`C:\Program Files\Git\mingw64\bin\git.exe`:            false,
		`C:\msys64\usr\bin\cat.exe`:                           false,
		`C:\Windows\System32\cmd.exe`:                         false,
	} {
		if got := c.LooksFirst(img); got != want {
			t.Errorf("LooksFirst(%s) = %v, want %v", img, got, want)
		}
	}
}
