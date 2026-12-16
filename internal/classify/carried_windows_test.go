package classify

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/cmdline"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// A signed runtime brought along with its own script (carried_windows.go)
// is judged as the script: critical. Everything that legitimately runs a
// runtime from your own folders stays as it was (a warning at most).
func TestCarriedRuntimeIsJudgedAsItsScript(t *testing.T) {
	venv := t.TempDir() // a real virtual environment's folder: its pyvenv.cfg is looked for
	os.WriteFile(filepath.Join(venv, "pyvenv.cfg"), []byte("home = x\n"), 0o644)
	const (
		autoit    = `C:\ProgramData\Xk3mQ\AutoIt3.exe`
		pyEmbed   = `C:\Users\bob\AppData\Roaming\pyembed\python.exe`
		nodeCopy  = `C:\Users\bob\AppData\Local\nodeapp\node.exe`
		javaCopy  = `C:\Users\bob\AppData\Local\jrt\bin\javaw.exe`
		ahk       = `C:\Users\Public\Libraries\AutoHotkey64.exe`
		realPy    = `C:\Users\bob\AppData\Local\Programs\Python\Python312\python.exe`
		uvPy      = `C:\Users\bob\AppData\Roaming\uv\python\cpython-3.12.7-windows-x86_64-none\python.exe`
		nvmNode   = `C:\Users\bob\AppData\Roaming\nvm\v20.18.0\node.exe`
		mcJava    = `C:\Users\bob\AppData\Roaming\.minecraft\runtime\java-runtime-delta\windows-x64\java-runtime-delta\bin\javaw.exe`
		portable  = `C:\tools\python-3.12-embed\python.exe`
		gamePy    = `C:\Users\bob\AppData\Local\Programs\CoolGame\runtime\python.exe`
		gameExe   = `C:\Users\bob\AppData\Local\Programs\CoolGame\CoolGame.exe`
		explorer  = `C:\Windows\explorer.exe`
		svchost   = `C:\Windows\System32\svchost.exe`
		msiexec   = `C:\Windows\System32\msiexec.exe`
		wscript   = `C:\Windows\System32\wscript.exe`
		cmdExe    = `C:\Windows\System32\cmd.exe`
		terminal  = `C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.21.3231.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe`
		claude    = `C:\Users\bob\.local\bin\claude.exe`
		bashGit   = `C:\Program Files\Git\usr\bin\bash.exe`
		pfScript  = `C:\Program Files\Tool\run.py`
		staleCopy = `C:\Users\bob\AppData\Local\oldtool\python.exe`
		unread    = `C:\ProgramData\Zq7\AutoIt3.exe` // (when it arrived can't be read)
	)
	venvPy := filepath.Join(venv, "Scripts", "python.exe")
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	old := timeNow
	timeNow = func() time.Time { return now }
	t.Cleanup(func() { timeNow = old })
	fresh, stale := now.Add(-3*time.Hour), now.Add(-90*24*time.Hour)
	born := map[string]time.Time{
		autoit: fresh, pyEmbed: now.Add(-50 * time.Hour), nodeCopy: fresh, javaCopy: fresh, ahk: fresh, realPy: fresh, uvPy: fresh,
		nvmNode: fresh, mcJava: fresh, portable: fresh, gamePy: fresh, venvPy: fresh, staleCopy: stale,
	}
	autoitSig := provenance.Result{Signed: true, Valid: true, Signer: "AutoIt Consulting Ltd"}
	psf := provenance.Result{Signed: true, Valid: true, Signer: "Python Software Foundation"}
	openjs := provenance.Result{Signed: true, Valid: true, Signer: "OpenJS Foundation"}
	oracle := provenance.Result{Signed: true, Valid: true, Signer: "Oracle America, Inc."}
	sigs := map[string]provenance.Result{
		autoit: autoitSig, unread: autoitSig, pyEmbed: psf, nodeCopy: openjs, javaCopy: oracle, ahk: {Signed: true, Valid: true, Signer: "AutoHotkey Foundation LLC"},
		realPy: psf, uvPy: psf, nvmNode: openjs, mcJava: oracle, portable: psf, gamePy: psf, venvPy: psf, staleCopy: psf,
		gameExe:  {Signed: true, Valid: true, Signer: "Cool Games Ltd"},
		explorer: ms, svchost: ms, msiexec: ms, wscript: ms, cmdExe: ms, terminal: ms,
		claude:  {Signed: true, Valid: true, Signer: "Anthropic, PBC"},
		bashGit: unsigned,
	}
	type proc struct{ image, cmd string }
	q := func(s string) string { return `"` + s + `"` }
	cases := []struct {
		name  string
		chain []proc // the reader first, then what started it, parent first
		tier  config.Tier
		why   string
	}{
		// Carried in: critical.
		{"AutoIt in ProgramData, started at sign-in", []proc{{autoit, q(autoit) + ` C:\ProgramData\Xk3mQ\update.a3x`}, {explorer, explorer}},
			config.TierCritical, `AutoIt3.exe is a copy that arrived today in the ProgramData folder`},
		{"embeddable Python from a scheduled task", []proc{{pyEmbed, q(pyEmbed) + ` C:\Users\bob\AppData\Roaming\pyembed\main.py`}, {svchost, `svchost.exe -k netsvcs -p -s Schedule`}},
			config.TierCritical, "in the last 3 days in your AppData folder"},
		{"Node with a script beside it, from an installer", []proc{{nodeCopy, q(nodeCopy) + ` index.js`}, {msiexec, `msiexec.exe /V`}},
			config.TierCritical, "running index.js from there, started by msiexec.exe"},
		{"Java from a script host", []proc{{javaCopy, q(javaCopy) + ` -jar C:\Users\bob\AppData\Local\jrt\app.jar`}, {wscript, `wscript.exe C:\Users\bob\AppData\Local\jrt\go.vbs`}},
			config.TierCritical, "running app.jar"},
		{"AutoHotkey from a double-clicked batch file", []proc{{ahk, q(ahk) + ` C:\Users\Public\Libraries\x.ahk`}, {cmdExe, `C:\Windows\System32\cmd.exe /c ""C:\Users\Public\Libraries\run.bat" "`}, {explorer, explorer}},
			config.TierCritical, "started by explorer.exe"},
		{"AutoIt whose arrival can't be read", []proc{{unread, q(unread) + ` C:\ProgramData\Zq7\update.a3x`}, {explorer, explorer}},
			config.TierCritical, `AutoIt3.exe is a copy that arrived lately (when, ABA can't tell) in the ProgramData folder`},
		{"started by something ABA can't see", []proc{{autoit, q(autoit) + ` C:\ProgramData\Xk3mQ\update.a3x`}},
			config.TierCritical, "something ABA can't see"},
		// Must stay as they were.
		{"the real Python install", []proc{{realPy, q(realPy) + ` C:\Users\bob\AppData\Roaming\x.py`}, {explorer, explorer}}, config.TierWarn, ""},
		{"a uv-managed Python", []proc{{uvPy, q(uvPy) + ` C:\Users\bob\proj\x.py`}, {svchost, "svchost.exe"}}, config.TierWarn, ""},
		{"a virtual environment's Python", []proc{{venvPy, q(venvPy) + ` C:\Users\bob\proj\x.py`}, {explorer, explorer}}, config.TierWarn, ""},
		{"nvm's Node", []proc{{nvmNode, q(nvmNode) + ` C:\Users\bob\proj\server.js`}, {svchost, "svchost.exe"}}, config.TierWarn, ""},
		{"Minecraft's own Java", []proc{{mcJava, q(mcJava) + ` -cp C:\Users\bob\AppData\Roaming\.minecraft\libraries\x.jar net.minecraft.client.main.Main`}, {explorer, explorer}}, config.TierWarn, ""},
		{"a portable Python typed at a terminal", []proc{{portable, q(portable) + ` C:\Users\bob\proj\x.py`}, {cmdExe, cmdExe}, {terminal, ""}}, config.TierWarn, ""},
		{"a coding agent runs it", []proc{{portable, q(portable) + ` C:\Users\bob\proj\x.py`}, {bashGit, `bash.exe -c "python x.py"`}, {claude, ""}}, config.TierWarn, ""},
		{"a game's own runtime, started by the game", []proc{{gamePy, q(gamePy) + ` C:\Users\bob\AppData\Local\Programs\CoolGame\game\main.py`}, {gameExe, ""}}, config.TierWarn, ""},
		{"a runtime that's been there for months", []proc{{staleCopy, q(staleCopy) + ` C:\Users\bob\AppData\Local\oldtool\t.py`}, {svchost, "svchost.exe"}}, config.TierWarn, ""},
		{"its script in Program Files", []proc{{pyEmbed, q(pyEmbed) + ` "` + pfScript + `"`}, {svchost, "svchost.exe"}}, config.TierWarn, ""},
		{"no script, code on the command line", []proc{{pyEmbed, q(pyEmbed) + ` -c "print(1)"`}, {svchost, "svchost.exe"}}, config.TierWarn, ""},
	}
	for _, tc := range cases {
		cmds := map[uint32]string{}
		var all []procinfo.Ancestor
		for i, p := range tc.chain {
			pid := uint32(1000 + 10*i)
			cmds[pid] = p.cmd
			if i > 0 {
				all = append(all, procinfo.Ancestor{PID: pid, Image: p.image, CreateTime: int64(100 - i)})
			}
		}
		anc := map[uint32][]procinfo.Ancestor{}
		for i := range tc.chain {
			anc[uint32(1000+10*i)] = all[min(i, len(all)):]
		}
		c := &Classifier{Env: env,
			CommandLine: func(pid uint32) string { return cmds[pid] },
			Ancestors:   func(pid uint32) []procinfo.Ancestor { return anc[pid] },
			Verify:      func(img string) provenance.Result { return sigs[img] },
			Product: func(img string) string {
				if img == claude {
					return "Claude Code"
				}
				return ""
			},
			Born: func(p string) time.Time { return born[p] },
		}
		reader := tc.chain[0].image
		v := c.Final(reader, 1000, Bait{ID: "chrome"}, sigs[reader])
		if tc.tier == config.TierCritical {
			if v.Tier != config.TierCritical || !strings.Contains(v.Reasons[0], tc.why) {
				t.Errorf("%s: got %s %q; want critical with %q", tc.name, v.Tier, v.Reasons, tc.why)
			}
			continue
		}
		if v.Tier == config.TierCritical {
			t.Errorf("%s: must stay as before, got %s %q", tc.name, v.Tier, v.Reasons)
		}
	}
	// Without knowing how new it is, nothing changes.
	c := &Classifier{Env: env, CommandLine: func(uint32) string { return q(autoit) + ` C:\ProgramData\Xk3mQ\update.a3x` },
		Ancestors: func(uint32) []procinfo.Ancestor { return []procinfo.Ancestor{{PID: 9, Image: explorer, CreateTime: 1}} },
		Verify:    func(img string) provenance.Result { return sigs[img] }}
	if v := c.Final(autoit, 1000, Bait{ID: "chrome"}, autoitSig); v.Tier == config.TierCritical {
		t.Errorf("no birth time: %s %q", v.Tier, v.Reasons)
	}
}

func TestScriptOfARuntime(t *testing.T) {
	for _, c := range []struct{ name, cmd, want string }{
		{"autoit3.exe", `AutoIt3.exe /ErrorStdOut C:\x\a.a3x arg`, `C:\x\a.a3x`},
		{"autoit3_x64.exe", `AutoIt3_x64.exe /AutoIt3ExecuteScript C:\x\b.au3`, `C:\x\b.au3`},
		{"autohotkey64.exe", `AutoHotkey64.exe /restart C:\x\c.ahk`, `C:\x\c.ahk`},
		{"javaw.exe", `javaw.exe -Xmx1G -jar C:\x\d.jar`, `C:\x\d.jar`},
		{"java.exe", `java.exe -cp C:\x\e.jar;C:\x\lib.jar Main`, `C:\x\e.jar`},
		{"python.exe", `python.exe -u C:\x\f.py`, `C:\x\f.py`},
		{"python.exe", `python.exe -c "x"`, ``},
		{"node.exe", `node.exe C:\x\g.js`, `C:\x\g.js`},
		{"deno.exe", `deno.exe run C:\x\h.ts`, `C:\x\h.ts`},
		{"perl.exe", `perl.exe -w C:\x\i.pl`, `C:\x\i.pl`},
	} {
		if got := scriptOf(c.name, cmdline.Windows(c.cmd)); got != c.want {
			t.Errorf("%s: %q, want %q", c.cmd, got, c.want)
		}
	}
}
