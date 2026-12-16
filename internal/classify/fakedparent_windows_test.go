package classify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// A program that names Explorer (or a terminal) as the parent of what it
// starts, to look started by you. The engine's chain goes by what really
// started each process (procinfo.Ancestor.Claimed marks where a parent was
// named instead; Unconfirmed, a parent ABA only has the child's word for):
// the trick by a program nobody vouches for is critical, a signed one's is
// judged as itself, and a parent only named earns no typed pass. A real
// double-click and a real typed command are as before.
func TestFakedParent(t *testing.T) {
	const (
		python   = `C:\Users\bob\AppData\Local\Temp\upd\py\pythonw.exe`
		pyInst   = `C:\Users\bob\AppData\Local\Programs\Python\Python312\python.exe`
		stealer  = `C:\Users\bob\AppData\Local\Temp\upd\upd.exe`
		signedL  = `C:\Program Files\Mozilla Firefox\firefox.exe`
		explorer = `C:\Windows\explorer.exe`
		cmdExe   = `C:\Windows\System32\cmd.exe`
		terminal = `C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.21.3231.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe`
	)
	psf := provenance.Result{Signed: true, Valid: true, Signer: "Python Software Foundation"}
	sigs := map[string]provenance.Result{python: psf, pyInst: psf, stealer: unsigned, explorer: ms, cmdExe: ms, terminal: ms,
		signedL: {Signed: true, Valid: true, Signer: "Mozilla Corporation"}}
	type link struct {
		image, cmd  string
		claimed     string
		unconfirmed bool
	}
	cases := []struct {
		name  string
		chain []link // the reader first, then what started it, parent first
		tier  config.Tier
		why   string // in the first reason
		faked string // Verdict.FakedParent
		typed bool
	}{
		{"a bundled Python, Explorer named as its parent by an unsigned program",
			[]link{{image: python, cmd: `pythonw.exe C:\Users\bob\AppData\Local\Temp\upd\main.py`}, {image: stealer, claimed: explorer}, {image: explorer}},
			config.TierCritical, "pythonw.exe was started by upd.exe, an unsigned program in your Temp folder", "explorer.exe", false},
		{"an interactive cmd, Windows Terminal named as its parent",
			[]link{{image: cmdExe, cmd: `cmd.exe /c type C:\Users\bob\x`}, {image: cmdExe, cmd: `cmd.exe`}, {image: stealer, claimed: terminal}, {image: explorer}},
			config.TierCritical, "which made it look as if WindowsTerminal.exe had started it", "WindowsTerminal.exe", false},
		{"the faker has exited: the record's word for it",
			[]link{{image: python, cmd: ""}, {image: stealer, claimed: "PID 4242"}},
			config.TierCritical, "which made it look as if PID 4242 had started it", "PID 4242", false},
		{"a signed launcher that names Explorer for its own reasons: judged as itself",
			[]link{{image: pyInst, cmd: ""}, {image: signedL, claimed: explorer}, {image: explorer}},
			config.TierWarn, "scripting runtime", "", false},
		{"a real double-click (as before)",
			[]link{{image: pyInst, cmd: ""}, {image: explorer}},
			config.TierWarn, "scripting runtime", "", false},
		{"a real typed command (as before)",
			[]link{{image: cmdExe, cmd: `cmd.exe /c type C:\Users\bob\x`}, {image: cmdExe, cmd: `cmd.exe`}, {image: terminal}, {image: explorer}},
			config.TierWarn, "was run from a terminal", "", true},
		{"a typed-looking cmd whose terminal is only named, not seen starting it: no typed pass",
			[]link{{image: cmdExe, cmd: `cmd.exe /c type C:\Users\bob\x`}, {image: cmdExe, cmd: `cmd.exe`}, {image: terminal, unconfirmed: true}, {image: explorer}},
			"", "", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			anc := map[uint32][]procinfo.Ancestor{}
			cmds := map[uint32]string{}
			var all []procinfo.Ancestor
			for i, l := range tc.chain {
				pid := uint32(1000 + 10*i)
				cmds[pid] = l.cmd
				if i > 0 {
					all = append(all, procinfo.Ancestor{PID: pid, Image: l.image, CreateTime: int64(100 - i), Claimed: l.claimed, Unconfirmed: l.unconfirmed})
				}
			}
			for i := range tc.chain {
				anc[uint32(1000+10*i)] = all[min(i, len(all)):]
			}
			c := &Classifier{Env: env,
				CommandLine: func(pid uint32) string { return cmds[pid] },
				Ancestors:   func(pid uint32) []procinfo.Ancestor { return anc[pid] },
				Verify:      func(img string) provenance.Result { return sigs[img] },
			}
			reader := tc.chain[0].image
			v := c.Final(reader, 1000, Bait{ID: "chrome"}, sigs[reader])
			if v.Typed != tc.typed || v.FakedParent != tc.faked {
				t.Fatalf("typed %v faked %q, want %v %q: %s %q", v.Typed, v.FakedParent, tc.typed, tc.faked, v.Tier, v.Reasons)
			}
			if tc.tier == "" {
				return // (only that it isn't typed)
			}
			if v.Tier != tc.tier || len(v.Reasons) == 0 || !strings.Contains(v.Reasons[0], tc.why) {
				t.Errorf("got %s %q; want %s with %q", v.Tier, v.Reasons, tc.tier, tc.why)
			}
			if tc.faked != "" && !v.Evasion {
				t.Error("a faked parent isn't marked as a trick")
			}
		})
	}
}
