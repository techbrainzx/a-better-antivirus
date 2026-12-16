package classify

// Coding agents on Windows (see agents.go).
//
// An agent is known by its Authenticode signature: the certificate's name,
// exactly, signed into the program itself (not through a Windows catalog),
// the program's file name, and, for every one whose program carries it, the
// product name in its version information, which the signature covers too.
// (Microsoft signs VS Code, and also PowerShell and dotnet.exe; Google and
// Anysphere ship signed Node.js and helpers: a copy of one of those renamed
// Code.exe has the right certificate and name, not the right product.)
// Checked on the publishers' own downloads:
//
//   - Anthropic, PBC: Claude Code (claude.exe, "Claude Code"); the Claude
//     app (claude.exe, "Claude"; not downloadable from here, not checked).
//   - OpenAI OpCo, LLC: codex.exe (npm's @openai/codex-win32-*; it has no
//     version information).
//   - OpenCode 2.5.1: the desktop and CLI share a file name but have
//     different signed products. The URL is part of the certificate name.
//   - Microsoft Corporation: VS Code (Code.exe, "Visual Studio Code").
//   - Anysphere, Inc.: Cursor (Cursor.exe, "Cursor"; the installer is signed
//     so, the program's own product name is VS Code's naming, unchecked).
//   - Exafunction, Inc.: Windsurf, now Devin (Devin.exe or Windsurf.exe).
//   - Google LLC: Antigravity (Antigravity.exe, "Antigravity"; Antigravity
//     IDE.exe). Antigravity.exe 2.37 comes unsigned in its own installer:
//     until Google signs it, it isn't recognized.
//   - T3 Tools Inc: T3 Code ("T3 Code (Beta).exe").
//   - Zed Industries Inc: Zed (Zed.exe, "Zed"; installer checked).
//
// Windows doesn't keep a chain of who started what the way macOS and Linux
// let ABA see it, so this file walks the ancestors of the reader
// (Classifier.Ancestors: the running ones, and those that have exited as
// ABA's record of process starts saw them) and checks each one's signature
// (Classifier.Verify).
//
// Git for Windows' bash and its tools (cat, grep, find… in Git\usr\bin)
// carry no signature at all. Installed in Program Files, where only an
// administrator can put them, they count as Git's own (see winLink.git).
// A copy anywhere else is a program like any other.

import (
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/cmdline"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

type winAgent struct {
	name     string
	signer   string   // the certificate's name (case and spacing aside)
	exes     []string // file names, lowercase
	products []string // product names in its version information; nil: it has none
	cli      bool     // run from a terminal or by an app (see startedByPerson)
}

var winAgents = []winAgent{
	{"Claude Code", "anthropic, pbc", []string{"claude.exe"}, []string{"Claude Code"}, true},
	{"Claude", "anthropic, pbc", []string{"claude.exe"}, []string{"Claude"}, false},
	{"Codex", "openai opco, llc", []string{"codex.exe"}, nil, true},
	{"OpenCode", "anomaly innovations, inc https://anoma.ly/", []string{"opencode.exe"}, []string{"OpenCode"}, false},
	{"OpenCode", "anomaly innovations, inc https://anoma.ly/", []string{"opencode.exe", "opencode-cli.exe"}, []string{"Bun"}, true},
	{"VS Code", "microsoft corporation", []string{"code.exe", "code - insiders.exe"}, []string{"Visual Studio Code", "Visual Studio Code - Insiders"}, false},
	{"Cursor", "anysphere, inc.", []string{"cursor.exe"}, []string{"Cursor"}, false},
	{"Windsurf", "exafunction, inc.", []string{"devin.exe", "windsurf.exe"}, []string{"Devin", "Windsurf"}, false},
	{"Antigravity", "google llc", []string{"antigravity.exe", "antigravity ide.exe"}, []string{"Antigravity", "Antigravity IDE"}, false},
	{"T3 Code", "t3 tools inc", []string{"t3 code (beta).exe", "t3 code.exe"}, []string{"T3 Code (Beta)", "T3 Code"}, false},
	{"Zed", "zed industries inc", []string{"zed.exe"}, []string{"Zed"}, false},
}

// agentExe: the file names of every agent's program, for a quick look
// before any signature is checked.
var agentExe = func() map[string]bool {
	m := map[string]bool{}
	for _, a := range winAgents {
		for _, e := range a.exes {
			m[e] = true
		}
	}
	return m
}()

// Windows' consoles and shells that an agent runs commands through (and
// Git's bash, which Claude Code uses): how they got their commands is
// looked at (see shellRun).
var (
	winShells   = set("cmd.exe", "powershell.exe", "pwsh.exe", "bash.exe", "sh.exe")
	winConsoles = set("conhost.exe", "openconsole.exe")
	// Windows programs that never serve an agent: they run scripts and
	// code in ways a command line doesn't show (see lolbins).
	neverServes = set("wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "msbuild.exe",
		"installutil.exe", "regasm.exe", "regsvcs.exe", "certutil.exe", "bitsadmin.exe", "cmstp.exe", "wmic.exe",
		"msxsl.exe", "hh.exe", "pcalua.exe", "scriptrunner.exe", "msdt.exe", "mavinject.exe", "applaunch.exe",
		"vbc.exe", "csc.exe", "jsc.exe", "aspnet_compiler.exe", "addinprocess.exe", "addinprocess32.exe",
		"addinutil.exe", "cvtres.exe", "caspol.exe", "ilasm.exe", "ieexec.exe", "wsl.exe", "forfiles.exe")
	// What runs scheduled tasks and services: a command-line agent they
	// start was started in the background, not by you.
	serviceHosts = set("svchost.exe", "services.exe", "taskhostw.exe", "taskeng.exe", "wmiprvse.exe", "wininit.exe",
		"winlogon.exe", "smss.exe", "lsass.exe", "runtimebroker.exe")
	// Where you type commands: a shell you type into is started by one.
	// (Task Manager's "Run new task" is a box a person types a command
	// into, as Explorer's Run box is.)
	terminalHosts = set("windowsterminal.exe", "openconsole.exe", "conhost.exe", "explorer.exe", "taskmgr.exe")
	// Git for Windows' folders, whose bash and tools Claude Code uses.
	gitDirs = []string{`\git\usr\bin\`, `\git\bin\`, `\git\mingw64\bin\`, `\git\cmd\`}
	// Git's own terminal (Git Bash's window), in its usr\bin.
	gitTerminals = set("mintty.exe")
)

// shellNames are the shells IsShell names.
var shellNames = winShells

// winLink is the reader or one of its running ancestors.
type winLink struct {
	pid   uint32
	image string
	name  string // lowercase file name
	loc   location
	sig   provenance.Result
	args  []string
	agent *winAgent
	// exited: it had exited when ABA looked (known from ABA's record of
	// process starts): its command line can't be read any more (its PID
	// may be someone else's), so args is empty.
	exited bool
	// unconfirmed: it's only the parent the link below it named, not seen
	// starting it (procinfo.Ancestor.Unconfirmed): nothing it would vouch
	// for (a terminal someone types into, an agent at work) counts.
	unconfirmed bool
	// ct: when it started (procinfo.Ancestor.CreateTime for ancestors).
	// Only native Codex recognition needs the reader's own start time.
	ct int64
}

// unconfirmedIn reports whether any of links[from..to] is only a named
// parent (see winLink.unconfirmed).
func unconfirmedIn(links []winLink, from, to int) bool {
	for i := max(from, 0); i <= to && i < len(links); i++ {
		if links[i].unconfirmed {
			return true
		}
	}
	return false
}

// How a shell got its commands.
const (
	runUnknown     = iota // can't tell
	runGiven              // on its command line: whoever started it wrote them
	runScript             // a script file (shellRun's path)
	runInteractive        // typed (or fed) into it
)

// shellRun says how a shell started with args gets its commands.
func shellRun(name string, args []string) (how int, script string) {
	if len(args) == 0 {
		return runUnknown, ""
	}
	rest := args[1:]
	switch name {
	case "cmd.exe":
		for i, a := range rest {
			l := strings.ToLower(a)
			if l == "/c" || l == "/k" || l == "/r" {
				cmd := strings.Join(rest[i+1:], " ")
				if f := cmdline.Windows(strings.Trim(strings.TrimSpace(cmd), `"`)); len(f) > 0 {
					first := strings.ToLower(f[0])
					if strings.HasSuffix(first, ".bat") || strings.HasSuffix(first, ".cmd") {
						return runScript, f[0]
					}
				}
				return runGiven, ""
			}
			if strings.HasPrefix(l, "/c") || strings.HasPrefix(l, "/k") {
				return runGiven, "" // (/c"…": the command right after it)
			}
		}
		return runInteractive, ""
	case "powershell.exe", "pwsh.exe":
		for i := 0; i < len(rest); i++ {
			l := strings.ToLower(rest[i])
			switch {
			case l == "-file" || l == "-f":
				if i+1 < len(rest) {
					return runScript, rest[i+1]
				}
				return runUnknown, ""
			case l == "-command" || l == "-c" || l == "-encodedcommand" || l == "-ec" || l == "-e" || strings.HasPrefix(l, "-enc"):
				if i+1 < len(rest) && rest[i+1] == "-" {
					return runUnknown, "" // (commands read from its input)
				}
				return runGiven, ""
			case l == "-executionpolicy" || l == "-ep" || l == "-windowstyle" || l == "-w" || l == "-inputformat" ||
				l == "-outputformat" || l == "-workingdirectory" || l == "-wd" || l == "-configurationname" || l == "-settingsfile":
				i++
			case strings.HasPrefix(l, "-"):
			default:
				if strings.HasSuffix(l, ".ps1") {
					return runScript, rest[i]
				}
				return runGiven, "" // (the rest is a command)
			}
		}
		return runInteractive, ""
	case "bash.exe", "sh.exe":
		return shellArgs(args)
	}
	return runUnknown, ""
}

// shellArgs reads a POSIX shell's command line (Git's bash): its script, or
// whether it was handed a command.
func shellArgs(args []string) (how int, script string) {
	for i := 1; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			if i+1 < len(args) {
				return runScript, args[i+1]
			}
			return runInteractive, ""
		case a == "--rcfile" || a == "--init-file":
			return runUnknown, "" // (a file of commands by another name)
		case a == "-o" || a == "+o" || a == "-O" || a == "+O":
			i++
		case strings.HasPrefix(a, "--") || a == "-":
		case len(a) > 1 && (a[0] == '-' || a[0] == '+'):
			if a[0] == '-' && strings.ContainsRune(a[1:], 'c') {
				return runGiven, ""
			}
		default:
			return runScript, a
		}
	}
	return runInteractive, ""
}

// winChain is the reader (pid, image; its signature sig if known) and its
// ancestors, parent first after it, each with its signature and command
// line (none for one that has exited: see winLink.exited). ok false: none
// of them could be an agent (any: whatever they are), or the chain can't be
// seen at all. It ends at an ancestor ABA can't see.
func (c *Classifier) winChain(pid uint32, image string, sig *provenance.Result, any bool) ([]winLink, bool) {
	if c.Ancestors == nil || c.Verify == nil || c.CommandLine == nil || image == "" {
		return nil, false
	}
	links := []winLink{{pid: pid, image: image, exited: pid != 0 && pid == c.Exited}}
	if !any && pid != 0 && !links[0].exited && c.StartOf != nil && strings.EqualFold(filepath.Base(image), "codex.exe") {
		links[0].ct = c.StartOf(pid)
	}
	for _, a := range c.Ancestors(pid) {
		// (Those that have exited too, as ABA's record saw them start: what
		// they were is known, not the command they ran. Trust that's read
		// off a command line isn't given to one of those: see serves.)
		if a.Image == "" || !strings.Contains(a.Image, `\`) {
			break
		}
		links = append(links, winLink{pid: a.PID, image: a.Image, exited: a.Exited, unconfirmed: a.Unconfirmed, ct: a.CreateTime})
	}
	maybe := any
	for i := range links {
		l := &links[i]
		l.name = toolName(strings.ToLower(filepath.Base(l.image)))
		maybe = maybe || agentExe[l.name] || l.name == "node.exe"
	}
	if !maybe {
		return nil, false
	}
	for i := range links {
		l := &links[i]
		l.loc = c.Env.locate(l.image, l.pid)
		if i == 0 && sig != nil {
			l.sig = *sig
		} else {
			l.sig = c.Verify(l.image)
		}
		if !l.exited {
			l.args = cmdline.Windows(c.CommandLine(l.pid))
		}
		l.agent = c.winAgentOf(l)
	}
	return links, true
}

// winAgentOf is the agent l's program is, if it's one.
func (c *Classifier) winAgentOf(l *winLink) *winAgent {
	// (One that has exited can't be asked whether it was made to run code
	// it wasn't shipped with: see winForeign. Agents run for hours; one
	// that's gone isn't vouched for.)
	if l.exited || !agentExe[l.name] || !l.sig.Valid || l.sig.Catalog {
		return nil
	}
	signer := strings.Join(strings.Fields(strings.ToLower(l.sig.Signer)), " ")
	for i := range winAgents {
		a := &winAgents[i]
		if a.signer != signer || !contains(a.exes, l.name) {
			continue
		}
		if a.products != nil {
			if c.Product == nil || !containsExact(a.products, strings.TrimSpace(c.Product(l.image))) {
				continue
			}
		}
		return a
	}
	return nil
}

// winOS: part of Windows (Microsoft's signature, in the Windows folder) or
// PowerShell 7 (Microsoft's, wherever it is).
func (l *winLink) winOS() bool {
	return l.sig.Valid && osVendor(l.sig.Signer) && (l.loc == locSystem || l.name == "pwsh.exe" || l.name == "openconsole.exe")
}

// git: Git for Windows' programs: signed, or in Program Files (Git's bash
// and its tools in usr\bin carry no signature; only an administrator can
// have put them there).
func (l *winLink) git() bool {
	return inGit(l.image) && (l.sig.Valid || l.loc == locProgramFiles)
}

// inGit reports whether image is in one of Git for Windows' folders.
func inGit(image string) bool {
	p := strings.ToLower(image)
	for _, d := range gitDirs {
		if strings.Contains(p, d) {
			return true
		}
	}
	return false
}

// vouched: signed, or Git's own (see git).
func (l *winLink) vouched() bool { return l.sig.Valid || l.git() }

// shell: one of the shells or consoles commands go through, the genuine one.
func (l *winLink) shell() bool {
	return (winShells[l.name] || winConsoles[l.name]) && (l.winOS() || l.git())
}

// scriptOK: a script only an administrator, or the agent's own install, can
// have put there.
func (c *Classifier) scriptOK(script string, roots ...string) bool {
	if script == "" || !filepath.IsAbs(script) {
		return false // (relative to a folder ABA can't see here)
	}
	if c.Env.locate(script, 1) != locUserWritable {
		return true
	}
	for _, r := range roots {
		if r != "" && strings.HasPrefix(strings.ToLower(script), strings.ToLower(r)) {
			return true
		}
	}
	return false
}

// root is the folder an agent's program is in (with a separator at the end).
func (l *winLink) root() string { return filepath.Dir(l.image) + `\` }

// serves reports whether links[i], between the agent at links[ai] and the
// read, is only the agent's hands: the agent's own programs, Windows' own
// tools, or a shell running a command it was given (or the agent's own
// terminal).
func (c *Classifier) serves(links []winLink, i, ai int, pkgDir string) bool {
	l := &links[i]
	if pkgDir != "" && strings.HasPrefix(strings.ToLower(l.image), strings.ToLower(pkgDir)) {
		return true
	}
	if !l.vouched() || neverServes[l.name] {
		return false
	}
	var ag *winLink
	if ai >= 0 {
		ag = &links[ai]
	}
	if ag != nil && l.agent == nil && strings.EqualFold(l.sig.Signer, ag.sig.Signer) && !l.sig.Catalog && !runtimes[l.name] && !lolbins[l.name] {
		return true // its own helper (Cursor's sandbox, Codex's command runner)
	}
	if winShells[l.name] {
		if !l.shell() {
			return false
		}
		if l.exited {
			// A shell that ran a command and was done before ABA looked (a
			// search an agent ran lasts milliseconds): what it was told to
			// run can't be read any more. The genuine shell, between
			// programs that are vouched for, counts as their hands, as one
			// handed a command does. (Accepted: a project's own script run
			// that way can't be told apart. Anything it started, a runtime
			// or a program of the project's, is still judged.)
			return true
		}
		how, script := shellRun(l.name, l.args)
		switch how {
		case runGiven:
			return true
		case runScript:
			roots := []string{pkgDir}
			if ag != nil {
				roots = append(roots, ag.root())
			}
			return c.scriptOK(script, roots...)
		case runInteractive:
			// The agent's own terminal (through a console), not a shell
			// something pipes commands into.
			for j := i + 1; j < len(links); j++ {
				if winConsoles[links[j].name] && links[j].shell() {
					continue
				}
				return links[j].agent != nil || (pkgDir != "" && links[j].name == "node.exe")
			}
		}
		return false
	}
	if winConsoles[l.name] {
		return l.shell()
	}
	if runtimes[l.name] {
		return false // (a script or module of a project's: not the agent)
	}
	return l.winOS() || l.git()
}

// aboveOK reports whether links[j], above an agent, is vouched for: signed,
// or where only an administrator can put programs, not running a script
// from a folder anything running as you can change, and not one of the
// Windows programs that run code a command line doesn't show.
func (c *Classifier) aboveOK(l *winLink) bool {
	if neverServes[l.name] {
		return false
	}
	if !l.sig.Valid && l.loc == locUserWritable {
		return false
	}
	if winShells[l.name] {
		if how, script := shellRun(l.name, l.args); how == runScript && !c.scriptOK(script) {
			return false
		}
	}
	if runtimes[l.name] {
		return false // (a script started the agent)
	}
	return true
}

// startedByPerson reports whether the command-line agent at links[ai] was
// started by you (in a terminal, from Explorer) or by another agent (an
// editor), not in the background (a scheduled task, a service), by a one-off
// command (a "Run" box command, a shortcut) nor by any other app (one of
// those could be malware with a signature of its own, borrowing the agent's
// trust).
func (c *Classifier) startedByPerson(links []winLink, ai int) bool {
	given := false
	for j := ai + 1; j < len(links); j++ {
		l := &links[j]
		switch {
		case l.agent != nil:
			return true
		case winConsoles[l.name] && l.shell():
			continue
		case winShells[l.name] && l.shell():
			if how, _ := shellRun(l.name, l.args); how != runInteractive {
				given = true
			}
			continue
		case serviceHosts[l.name] && l.winOS():
			return false
		}
		return !given && !unconfirmedIn(links, ai+1, j) && (l.winOS() || l.terminal())
	}
	return false
}

// terminal: Windows' own terminals and Explorer, Microsoft's.
func (l *winLink) terminal() bool {
	return terminalHosts[l.name] && l.sig.Valid && osVendor(l.sig.Signer) && !l.unconfirmed
}

// winForeign says why an agent's process runs code it wasn't shipped with
// (see takeover), "" if it doesn't.
func (c *Classifier) winForeign(l *winLink) string {
	var env []string
	if c.Environ != nil {
		env = c.Environ(l.pid)
	}
	return l.foreignCode(env)
}

func (l *winLink) foreignCode(env []string) string {
	root := strings.ToLower(l.root())
	own := func(p string) bool { return strings.HasPrefix(strings.ToLower(p), root) }
	abs := func(p string) string {
		if filepath.IsAbs(p) {
			return filepath.Clean(p)
		}
		return `?\` + p // (relative to a folder ABA can't see here: not the agent's own)
	}
	return takeover(l.args, env, own, abs)
}

// byAgent is the verdict for a read with a coding agent behind it (see
// agents.go). ok false: there's none, or the read is judged as before.
func (c *Classifier) byAgent(image string, pid uint32, sig *provenance.Result) (Verdict, bool) {
	if !AgentsTrusted() {
		return Verdict{}, false
	}
	links, ok := c.winChain(pid, image, sig, false)
	if !ok {
		return Verdict{}, false
	}
	v, ok := c.signedAgent(links)
	if !ok {
		v, ok = c.npmAgent(links)
	}
	if ok && links[0].exited {
		v.Reasons = append(v.Reasons, exitedNote)
	}
	return v, ok
}

// exitedNote is what's said of a reader that had exited before ABA looked,
// judged by what started it as ABA's record of the programs that ran saw it.
const exitedNote = "it had finished before ABA looked: what started it is from ABA's record of the programs that ran"

func (c *Classifier) signedAgent(links []winLink) (Verdict, bool) {
	ai := -1
	for i := range links {
		if links[i].agent != nil {
			ai = i
			break
		}
	}
	if ai < 0 {
		return Verdict{}, false
	}
	ag := &links[ai]
	if unconfirmedIn(links, 1, ai) {
		return Verdict{}, false // (the agent only named as a parent on the way)
	}
	for i := 0; i < ai; i++ {
		if !c.serves(links, i, ai, "") {
			return Verdict{}, false
		}
	}
	for j := ai; j < len(links); j++ {
		l := &links[j]
		if l.agent != nil {
			if c.winForeign(l) != "" {
				return Verdict{}, false
			}
		} else if !c.aboveOK(l) {
			return Verdict{}, false
		}
	}
	if ag.agent.cli && !c.startedByPerson(links, ai) {
		return Verdict{}, false
	}
	me := &links[0]
	return Verdict{Tier: config.TierInfo, NoStop: true, Agent: ag.agent.name, Session: ag.as(), Reasons: []string{
		agentNote(filepath.Base(me.image), ag.agent.name, filepath.Base(ag.image), ag.sig.Signer), me.sig.String()}}, true
}

// npmAgent: a coding agent installed with npm, its entry script run by a
// signed Node.js, from a shell you type into in a terminal.
func (c *Classifier) npmAgent(links []winLink) (Verdict, bool) {
	for i := range links {
		l := &links[i]
		if l.name != "node.exe" || !l.sig.Valid {
			continue
		}
		script := pythonScript(l.args[min(1, len(l.args)):]) // (node's options read alike, for this)
		if script == "" || !filepath.IsAbs(script) {
			continue
		}
		script = filepath.Clean(script)
		// npm's folder for everyone's packages: in your AppData, or next to a
		// Node.js installed for all users (or by nvm for Windows).
		const appData = `\appdata\roaming\npm\node_modules\`
		var roots []string
		if k := strings.Index(strings.ToLower(script), appData); k >= 0 {
			roots = append(roots, script[:k+len(appData)])
		}
		roots = append(roots, filepath.Dir(l.image)+`\node_modules\`)
		pkgDir, name := npmEntry(script, roots, `\`, true)
		if pkgDir == "" {
			continue
		}
		pkgDir += `\`
		npmBin := pkgDir[:strings.LastIndex(strings.ToLower(pkgDir), `\node_modules\`)]
		shell := c.typedShell(links, i, npmBin)
		if shell == "" {
			return Verdict{}, false
		}
		for j := 0; j < i; j++ {
			if !c.serves(links, j, -1, pkgDir) {
				return Verdict{}, false
			}
		}
		me := &links[0]
		v := Verdict{Tier: config.TierWarn, NoStop: true, Agent: name, AgentPackage: strings.TrimSuffix(pkgDir, `\`), Session: l.as(), Reasons: []string{
			npmNote(filepath.Base(me.image), name, script, shell), me.sig.String()}}
		// npm starts the signed Codex program as a child of Node. Its own
		// reads aren't commands run by the agent. Require the direct launch
		// and both embedded publisher signatures, beyond the npm warning
		// checks above. Helpers in the package still count as commands.
		if i == 1 && name == "Codex" && c.nativeCodex(me, l, pkgDir, script) {
			v.NativeAgentPID = me.pid
		}
		return v, true
	}
	return Verdict{}, false
}

func (c *Classifier) nativeCodex(reader, node *winLink, pkgDir, script string) bool {
	if c.StartOf == nil || reader.ct <= 0 || node.ct <= 0 || node.ct > reader.ct {
		return false
	}
	if reader.agent == nil || reader.agent.name != "Codex" || len(reader.args) == 0 ||
		!strings.HasPrefix(strings.ToLower(reader.image), strings.ToLower(pkgDir)) {
		return false
	}
	if node.unconfirmed || node.sig.Catalog || !strings.EqualFold(node.sig.Signer, "OpenJS Foundation") ||
		len(node.args) < 2 || !strings.EqualFold(filepath.Clean(node.args[1]), script) || c.Environ == nil {
		return false
	}
	for _, l := range []*winLink{reader, node} {
		if env := c.Environ(l.pid); env == nil || l.foreignCode(env) != "" {
			return false
		}
	}
	// Both PIDs must still belong to the processes whose launch and
	// environments we inspected. Otherwise keep the ordinary npm warning.
	return c.StartOf(node.pid) == node.ct && c.StartOf(reader.pid) == reader.ct
}

// typedShell is the shell someone typed the command that started
// links[i] into (its name), "" if it wasn't started that way: an
// interactive shell started by a terminal, Explorer or a coding agent,
// through npm's own command shims (in npmBin) at most.
func (c *Classifier) typedShell(links []winLink, i int, npmBin string) string {
	for j := i + 1; j < len(links); j++ {
		l := &links[j]
		if !winShells[l.name] || !l.shell() {
			return ""
		}
		how, script := shellRun(l.name, l.args)
		switch how {
		case runScript:
			if strings.EqualFold(filepath.Dir(script), filepath.Clean(npmBin)) {
				continue // npm's codex.cmd
			}
			return ""
		case runInteractive:
			for k := j + 1; k < len(links); k++ {
				h := &links[k]
				if (h.agent != nil || h.terminal()) && !unconfirmedIn(links, i+1, k) {
					return l.name
				}
				return ""
			}
		}
		return ""
	}
	return ""
}

// A command typed at a terminal.
//
// People search and read their own files from a terminal: findstr in
// cmd, Get-Content in PowerShell, grep or cat in Git Bash. A program a
// shell someone types into ran for them (an interactive shell, started by
// Windows Terminal, the console, Explorer, or Git Bash's own window) is
// told so in a warning, not taken for a stealer. Narrowly:
//
//   - Only the programs that read whatever they're told (Windows' own
//     shells and tools, Git's bash and tools), with nothing between them
//     and that shell but shells handed a command and tools of the same
//     kind. A program in its own right is judged as before.
//   - Never the interactive shell itself: whatever is pasted into a
//     terminal runs inside it ("paste this into PowerShell" is how a lot
//     of stealers get in), so its own reads are judged as before.
//   - Going through several apps' data is still a sweep: people grep their
//     home folder, but stealers pasted into a terminal do the same.

// typedReaders: the programs the typed rule is about (see byTyped).
func typedReader(image, name string) bool {
	return winShells[name] || lolbins[name] || inGit(image)
}

// terminalHost: what a shell someone types into is started by: Windows'
// own terminals and Explorer (see terminal), or Git Bash's window, Git's
// own in Program Files.
func (l *winLink) terminalHost() bool {
	return l.terminal() || (gitTerminals[l.name] && l.git())
}

// byTyped is the verdict for a read by a command typed at a terminal (see
// above). ok false: it wasn't one.
func (c *Classifier) byTyped(image, name string, pid uint32, sig *provenance.Result, sigNote string) (Verdict, bool) {
	if !typedReader(image, name) {
		return Verdict{}, false
	}
	links, ok := c.winChain(pid, image, sig, true)
	if !ok {
		return Verdict{}, false
	}
	shell, at, by := c.typedInto(links)
	if by > 0 {
		// A console a program nobody vouches for opened (see
		// terminalStartedByStranger): judged by that program, as one it
		// started itself would be.
		s := &links[by]
		var through []string
		for j := 1; j < by; j++ {
			through = append(through, links[j].name)
		}
		if len(through) > maxGoBetweens {
			through = append(through[:maxGoBetweens], "...")
		}
		// (With when it started: a stealer still running is then the
		// catch itself, Verdict.Starter, not the tool it had type.)
		a := procinfo.Ancestor{PID: s.pid, Image: s.image, Exited: s.exited, CreateTime: s.ct}
		return c.judgeLauncher(name, a, s.loc, &s.sig, through, nil, Bait{}, sigNote)
	}
	if shell == "" {
		return Verdict{}, false
	}
	me := &links[0]
	v := Verdict{Tier: config.TierWarn, Typed: true, Session: links[at].as(), Reasons: []string{
		filepath.Base(me.image) + " was run from a terminal (" + shell + "): fine if you typed that yourself, but a script can read your files the same way", me.sig.String()}}
	if me.exited {
		v.Reasons = append(v.Reasons, exitedNote)
	}
	return v, true
}

// typedInto names the shell someone types into that links[0] was run
// from, and its place in links ("" if it wasn't): an interactive, genuine shell started by a
// terminal (through Git's own launchers of the same shell at most), with
// only shells handed a command and tools between, never links[0] itself.
// by is the place of the program nobody vouches for that opened that
// terminal, if one did (then shell is ""; 0 if none did).
func (c *Classifier) typedInto(links []winLink) (shell string, at, by int) {
	for i := 1; i < len(links); i++ {
		l := &links[i]
		if !winShells[l.name] || !l.shell() || l.exited {
			continue
		}
		if how, _ := shellRun(l.name, l.args); how != runInteractive {
			continue
		}
		for j := 0; j < i; j++ {
			if !c.serves(links, j, -1, "") {
				return "", 0, 0
			}
		}
		// Up to the terminal: Git's bash.exe in Git\bin starts the one in
		// usr\bin the same way, interactive too.
		for k := i + 1; k < len(links); k++ {
			h := &links[k]
			if h.terminalHost() {
				if unconfirmedIn(links, 1, k) {
					return "", 0, 0 // (a shell or terminal on the way only named as a parent)
				}
				if j := c.terminalStartedByStranger(links, k); j > 0 {
					return "", 0, j
				}
				return l.name + " in " + filepath.Base(h.image), i, 0
			}
			if !(winShells[h.name] && h.git() && !h.exited) {
				return "", 0, 0
			}
			if how, _ := shellRun(h.name, h.args); how != runInteractive {
				return "", 0, 0
			}
		}
		return "", 0, 0
	}
	return "", 0, 0
}

// terminalStartedByStranger is the place in links of the program nobody
// vouches for (no valid signature, in a folder you can write to) that
// started the terminal links[k], looking past Windows' own consoles,
// terminals, their wt.exe launcher and shells on the way; 0 if it wasn't
// one (or Explorer, the desktop itself, or what can't be seen). A program
// that opens a console and a shell in it can type into them as easily as
// a person: what is typed there is its own doing, not yours.
func (c *Classifier) terminalStartedByStranger(links []winLink, k int) int {
	if links[k].name == "explorer.exe" {
		return 0
	}
	for j := k + 1; j < len(links) && j <= k+maxGoBetweens; j++ {
		s := &links[j]
		if s.name == "explorer.exe" {
			return 0
		}
		if s.terminal() || (goBetweens[s.name] && s.winOS()) || (s.name == "wt.exe" && s.sig.Valid && osVendor(s.sig.Signer)) {
			continue
		}
		if s.loc == locUserWritable && !s.sig.Valid {
			return j
		}
		return 0
	}
	return 0
}

// as is l as an ancestor: what a typed command's or a coding agent's bait
// reads are counted by (see Verdict.Session). Its start time is the
// engine's to look up (0 here).
func (l *winLink) as() procinfo.Ancestor {
	return procinfo.Ancestor{PID: l.pid, Image: l.image}
}
