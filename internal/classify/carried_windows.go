package classify

// A signed runtime carried in, not installed.
//
// AutoIt, Python, Node, AutoHotkey, Java and the like are signed by their
// makers, so the copy a program brings along with its own script is as
// signed as the one people install. What gives the carried one away is
// everything around it:
//
//   - where it sits: a folder anyone can write to that no installer or
//     package manager of that runtime uses (ProgramData, AppData, a fresh
//     folder of its own), not Program Files and not where Python, Node,
//     Java and the developer tools that manage them put their copies;
//   - how new it is there: it arrived within carriedFresh;
//   - what it runs: a script file from a folder anyone can write to;
//   - who started it: nothing that vouches for the start. A coding agent,
//     a command typed at a terminal, or a signed program of its own (an
//     app, a game's launcher, an editor) vouches; Windows starting it by
//     itself (a sign-in entry, a scheduled task, a shortcut or a double
//     click through Explorer, an installer's custom action) or something
//     ABA can't see doesn't.
//
// All four together: the runtime's signature says nothing about the script,
// which nobody signed, so the read is judged as the script's (critical),
// like an unsigned program in your folders.

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/cmdline"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// carriedFresh: a runtime that arrived in its folder longer ago than this
// has been part of this computer for a while (a portable tool, an app's
// own copy).
const carriedFresh = 30 * 24 * time.Hour

// runtimeHomes are where runtimes are installed or managed for people
// (lower case, as parts of a path): the official per-user installs, the
// Store's, and every version manager and package manager that keeps its
// copies in your folders.
var runtimeHomes = []string{
	// Python
	`\appdata\local\programs\python\`, `\appdata\local\microsoft\windowsapps\`, `\appdata\local\packages\pythonsoftwarefoundation.`,
	`\.pyenv\`, `\pyenv-win\`, `\anaconda3\`, `\miniconda3\`, `\miniforge3\`, `\mambaforge\`, `\micromamba\`, `\.conda\`,
	`\appdata\roaming\uv\`, `\appdata\local\uv\`, `\.local\share\uv\`, `\pipx\`, `\.virtualenvs\`, `\pypoetry\`, `\hatch\`,
	`\appdata\local\programs\thonny\`,
	// Node, Bun, Deno
	`\appdata\roaming\nvm\`, `\appdata\local\nvm\`, `\nvm4w\`, `\fnm\`, `\fnm_multishells\`, `\volta\`,
	`\appdata\local\programs\nodejs\`, `\.bun\`, `\.deno\`, `\appdata\roaming\npm\`, `\pnpm\`,
	// Java
	`\.jdks\`, `\.gradle\`, `\.m2\`, `\.minecraft\`, `\appdata\local\packages\microsoft.4297127d64ec6_8wekyb3d8bbwe\`,
	`\.sdkman\`, `\jetbrains\`, `\appdata\local\android\`, `\android\sdk\`,
	// Ruby, Perl, PHP, Lua, AutoHotkey, .NET
	`\.rbenv\`, `\ruby\bin\`, `\strawberry\`, `\.dotnet\`, `\autohotkey\`,
	// Package managers and version managers for everything
	`\scoop\apps\`, `\chocolatey\`, `\mise\installs\`, `\.asdf\`, `\winget\packages\`, `\appdata\local\microsoft\winget\`,
}

// runtimeHome reports whether image is where runtimes are installed or
// managed for people (runtimeHomes), or a virtual environment's own copy.
func runtimeHome(image string) bool {
	p := strings.ToLower(image)
	for _, h := range runtimeHomes {
		if strings.Contains(p, h) {
			return true
		}
	}
	// A Python virtual environment: Scripts\python.exe, its pyvenv.cfg one
	// folder up (made on this computer by venv, virtualenv, uv or poetry).
	if filepath.Base(filepath.Dir(p)) == "scripts" {
		if _, err := os.Stat(filepath.Join(filepath.Dir(filepath.Dir(image)), "pyvenv.cfg")); err == nil {
			return true
		}
	}
	return false
}

// windowsStarters are Windows' own programs that start whatever they were
// told to, on their own (at sign-in, on a schedule, for a shortcut or a
// double click, an installer's actions): they vouch for nothing about what
// they start.
var windowsStarters = set("explorer.exe", "svchost.exe", "taskhostw.exe", "taskeng.exe", "msiexec.exe", "rundll32.exe",
	"wmiprvse.exe", "userinit.exe", "sihost.exe", "runtimebroker.exe", "services.exe", "wininit.exe", "winlogon.exe",
	"dllhost.exe", "wscript.exe", "cscript.exe", "mshta.exe", "regsvr32.exe", "forfiles.exe", "schtasks.exe",
	"runonce.exe", "rundll.exe", "pcalua.exe", "conhost.exe")

// scriptOf is the script file a runtime started with args runs ("" for
// none, or code given on the command line).
func scriptOf(name string, args []string) string {
	if len(args) < 2 {
		return ""
	}
	rest := args[1:]
	switch {
	case pythons[name] || name == "py.exe" || name == "pyw.exe" || name == "node.exe" || name == "bun.exe" || name == "deno.exe":
		if name == "deno.exe" && len(rest) > 1 && rest[0] == "run" {
			rest = rest[1:]
		}
		return pythonScript(rest)
	case strings.HasPrefix(name, "autoit3"):
		for i := 0; i < len(rest); i++ {
			if strings.EqualFold(rest[i], "/AutoIt3ExecuteScript") && i+1 < len(rest) {
				return rest[i+1]
			}
			if !strings.HasPrefix(rest[i], "/") {
				return rest[i]
			}
		}
	case strings.HasPrefix(name, "autohotkey"):
		for _, a := range rest {
			if !strings.HasPrefix(a, "/") {
				return a
			}
		}
	case name == "java.exe" || name == "javaw.exe":
		for i := 0; i < len(rest)-1; i++ {
			switch strings.ToLower(rest[i]) {
			case "-jar":
				return rest[i+1]
			case "-cp", "-classpath", "--class-path":
				return strings.Split(rest[i+1], ";")[0]
			}
		}
	default:
		for _, a := range rest {
			if !strings.HasPrefix(a, "-") {
				return a
			}
		}
	}
	return ""
}

// byCarried judges a validly signed runtime (name, at image) carried in
// with its own script (see the top of this file). ok false: it isn't one,
// or it can't be told.
func (c *Classifier) byCarried(image, name string, pid uint32, sig *provenance.Result, sigNote string) (Verdict, bool) {
	if c.Born == nil || c.CommandLine == nil || c.Exited == pid && pid != 0 {
		return Verdict{}, false
	}
	if c.Env.locate(image, pid) != locUserWritable || runtimeHome(image) {
		return Verdict{}, false
	}
	// (Zero: not known, which counts as just now. No later than ABA first
	// saw a program its signer signs run there: floor.go.)
	var signed provenance.Result
	if sig != nil {
		signed = *sig
	}
	born := Arrival(image, signed, c.Born(image))
	if !born.IsZero() && timeNow().Sub(born) > carriedFresh {
		return Verdict{}, false
	}
	script := scriptOf(name, cmdline.Windows(c.CommandLine(pid)))
	if script == "" {
		return Verdict{}, false
	}
	if !filepath.IsAbs(script) {
		// (Run from its own folder, as carried runtimes are: where it is.)
		script = filepath.Join(filepath.Dir(image), script)
	}
	if c.Env.locate(script, 0) != locUserWritable {
		return Verdict{}, false
	}
	who, vouched := c.carriedStarter(pid, image, sig)
	if vouched {
		return Verdict{}, false
	}
	when := "today"
	if born.IsZero() {
		when = "lately (when, ABA can't tell)"
	} else if age := timeNow().Sub(born); age >= 24*time.Hour {
		when = "in the last " + plural(int(age.Hours()/24)+1, "day")
	}
	// (Its name as it is on disk, AutoIt3.exe, not the lower-cased one the
	// rules compare: the card's first line is this, and the person looks
	// for that file.)
	return Verdict{Tier: config.TierCritical, Reasons: []string{
		filepath.Base(image) + " is a copy that arrived " + when + " in " + userFolder(image) + " (" + shortDir(image) + "), where it isn't installed, running " +
			filepath.Base(script) + " from there, started by " + who + ": its signature says nothing about that script, which nobody signed",
		sigNote}}, true
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return itoa(n) + " " + what + "s"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// carriedStarter says what started the runtime (pid), in a few words, and
// whether it vouches for the start: a coding agent, a command typed at a
// terminal, or a signed program of its own. Windows' shells and consoles
// handed a command, and other signed runtimes, are looked past.
func (c *Classifier) carriedStarter(pid uint32, image string, sig *provenance.Result) (string, bool) {
	links, ok := c.winChain(pid, image, sig, true)
	if !ok || len(links) < 2 {
		return "something ABA can't see", false
	}
	for i := 1; i < len(links); i++ {
		l := &links[i]
		switch {
		case l.agent != nil:
			return l.agent.name, true
		case winShells[l.name] && l.shell():
			how, _ := shellRun(l.name, l.args)
			if how == runInteractive && i+1 < len(links) && (links[i+1].terminalHost() || links[i+1].agent != nil) {
				return "a command typed in " + l.name, true
			}
			continue // a shell handed a command or a script: what started it says more
		case winConsoles[l.name] && l.winOS():
			continue
		case runtimes[l.name] && l.sig.Valid:
			continue // (py.exe to python.exe, java.exe to javaw.exe)
		case windowsStarters[l.name] && l.winOS():
			return l.name + ", which starts whatever it's told to", false
		case l.sig.Valid && !l.sig.Catalog:
			return l.name + " (" + l.sig.Signer + ")", true
		case l.loc == locProgramFiles || l.loc == locSystem:
			// (Only an administrator can have put it there: an installed program.)
			return l.name, true
		default:
			return l.name + ", which nobody signed", false
		}
	}
	return "something that has exited", false
}
