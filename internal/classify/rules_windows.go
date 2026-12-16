package classify

// What severity is judged by on Windows: the programs stealers run as or hide
// in, the folders only administrators can write to, and how Windows writes
// paths and command lines.

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	cmdargs "github.com/vulnix0x4/a-better-antivirus/internal/cmdline"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/sysenv"
)

// systemCritical are the Windows processes ABA never suspends or kills:
// doing so would hang or crash Windows or the desktop.
var systemCritical = set(
	"csrss.exe", "lsass.exe", "wininit.exe", "winlogon.exe", "services.exe", "smss.exe", "svchost.exe",
	"explorer.exe", "dwm.exe", "msmpeng.exe", "fontdrvhost.exe", "lsaiso.exe", "sihost.exe", "ctfmon.exe", "audiodg.exe",
)

// kernelNames are processes without an executable on disk.
var kernelNames = set("system", "registry", "memory compression", "secure system")

// ProtectedProcess reports whether image is one of the Windows processes ABA
// must never freeze. The name alone doesn't count: a stealer calling itself
// svchost.exe in your Temp folder would otherwise be untouchable. It has to be
// the real file, in the folder Windows keeps it in (which only administrators
// can write to).
func (c *Classifier) ProtectedProcess(image string) bool {
	if !strings.Contains(image, `\`) {
		return kernelNames[strings.ToLower(image)]
	}
	name := strings.ToLower(filepath.Base(image))
	if !systemCritical[name] {
		return false
	}
	dir := filepath.Dir(image)
	switch name {
	case "explorer.exe":
		return paths.Same(dir, c.Env.WinDir)
	case "msmpeng.exe":
		return paths.Under(image, filepath.Join(c.Env.ProgramData, `Microsoft\Windows Defender`)) ||
			paths.Under(image, filepath.Join(c.Env.ProgramFiles, "Windows Defender"))
	}
	return paths.Same(dir, filepath.Join(c.Env.WinDir, "System32"))
}

var lolbins = winLolbins

// windowsReaders are the Windows programs with a real reason to open a file
// in your profile in the background (preview pane). Any other Windows program
// reading a bait is suspicious: malware hides inside them (injection).
var windowsReaders = set("prevhost.exe")

var runtimes = winRuntimes

// dropZones are where downloaded and double-clicked files land. AppData is left
// out on purpose: tools installed with npm or pip run their scripts from there.
var dropZones = []struct{ seg, name string }{
	{`\desktop\`, "Desktop"},
	{`\downloads\`, "Downloads folder"},
	{`\appdata\local\temp\`, "Temp folder"},
	{`\windows\temp\`, "Temp folder"},
}

// DroppedScript returns the first argument of a runtime's command line that is
// an absolute path in a drop zone (Desktop, Downloads, Temp), and which zone.
func DroppedScript(cmdline string) (path, where string) {
	args := cmdargs.Windows(cmdline)
	for _, a := range args[min(1, len(args)):] {
		if len(a) < 3 || !(a[1] == ':' && (a[2] == '\\' || a[2] == '/') || strings.HasPrefix(a, `\\`)) {
			continue
		}
		// (Named any way that's the same folder: \\?\, this computer's
		// C$ share, DOWNLO~1, "Downloads.": see paths.Plain.)
		p := strings.ToLower(paths.Plain(strings.ReplaceAll(a, "/", `\`))) + `\`
		for _, z := range dropZones {
			if strings.Contains(p, z.seg) {
				return a, z.name
			}
		}
	}
	return "", ""
}

// Built-in ignores: real-time AV and the search indexer touch everything.
// Matched on full path (dirs are admin-only), plus a Microsoft signature when known.
var builtinIgnore = []string{
	`%ProgramData%\Microsoft\Windows Defender\Platform\*\MsMpEng.exe`,
	`%ProgramData%\Microsoft\Windows Defender\Platform\*\MpDefenderCoreService.exe`,
	`%ProgramData%\Microsoft\Windows Defender\Platform\*\NisSrv.exe`,
	`%ProgramFiles%\Windows Defender\MsMpEng.exe`,
	`%SystemRoot%\System32\SearchProtocolHost.exe`,
	`%SystemRoot%\System32\SearchIndexer.exe`,
	`%SystemRoot%\System32\SearchFilterHost.exe`,
}

// osVendor reports whether signer is the maker of the operating system.
func osVendor(signer string) bool { return strings.Contains(signer, "Microsoft") }

// systemTool: signed by Microsoft, directly in System32 or SysWOW64.
func systemTool(image string, sig provenance.Result) bool {
	w := DefaultEnv().WinDir
	if !OSVendorSigned(sig) || w == "" {
		return false
	}
	dir := filepath.Dir(image)
	return paths.Same(dir, filepath.Join(w, "System32")) || paths.Same(dir, filepath.Join(w, "SysWOW64"))
}

type Env struct {
	WinDir, WinTemp, ProgramFiles, ProgramFilesX86, ProgramData string
}

// DefaultEnv is this machine's: from its settings, not the environment (an
// elevated CLI has the person's own variables; see package sysenv).
func DefaultEnv() Env {
	m := sysenv.Machine().Defaults()
	return Env{
		WinDir:          m.SystemRoot,
		WinTemp:         filepath.Join(m.SystemRoot, "Temp"),
		ProgramFiles:    m.ProgramFiles,
		ProgramFilesX86: m.ProgramFilesX86,
		ProgramData:     m.ProgramData,
	}
}

func (e Env) expand(p string) string {
	r := strings.NewReplacer("%ProgramData%", e.ProgramData, "%ProgramFiles%", e.ProgramFiles, "%SystemRoot%", e.WinDir)
	return r.Replace(p)
}

// userWritableWinDirs are the folders inside the Windows folder that a
// standard user can put a program in (by default: Windows' own ACLs).
// A program there is judged like one in your own folders.
var userWritableWinDirs = []string{
	`Temp`, `Tasks`, `Tracing`, `Registration\CRMLog`,
	`System32\FxsTmp`, `System32\com\dmp`, `System32\Microsoft\Crypto\RSA\MachineKeys`,
	`System32\spool\PRINTERS`, `System32\spool\SERVERS`, `System32\spool\drivers\color`,
	`System32\Tasks`, `System32\Tasks_Migrated`,
	`SysWOW64\FxsTmp`, `SysWOW64\com\dmp`, `SysWOW64\Tasks`,
}

func (e Env) locate(image string, pid uint32) location {
	if pid == 4 || image == "" || strings.EqualFold(image, "System") {
		return locKernel
	}
	if e.WinDir != "" && paths.Under(image, e.WinDir) {
		for _, d := range userWritableWinDirs {
			if paths.Under(image, filepath.Join(e.WinDir, d)) {
				return locUserWritable
			}
		}
	}
	switch {
	case paths.Under(image, e.WinTemp):
		return locUserWritable
	case paths.Under(image, e.WinDir):
		return locSystem
	case paths.Under(image, e.ProgramFiles), e.ProgramFilesX86 != "" && paths.Under(image, e.ProgramFilesX86):
		return locProgramFiles
	case paths.Under(image, filepath.Join(e.ProgramData, `Microsoft\Windows Defender\Platform`)):
		return locProgramFiles
	}
	return locUserWritable
}

// byLocation is the verdict for a program that none of the earlier rules
// settled: by where it lives and who signed it.
func (c *Classifier) byLocation(image, name string, pid uint32, loc location, sig *provenance.Result, sigNote string) Verdict {
	valid := sig != nil && sig.Valid
	signer := ""
	if sig != nil {
		signer = sig.Signer
	}
	switch loc {
	case locSystem:
		// Being in the Windows folder proves little by itself (the few of
		// its subfolders anyone can write to count as user folders: see
		// userWritableWinDirs). What Windows ships is signed by Microsoft.
		microsoft := valid && strings.Contains(signer, "Microsoft")
		if microsoft && (windowsReaders[name] || (c.UserSession != nil && !c.UserSession(pid))) {
			return Verdict{Tier: config.TierInfo, Reasons: []string{"Windows component", sigNote}}
		}
		if microsoft {
			return Verdict{Tier: config.TierWarn, Reasons: []string{name + " (part of Windows) has no reason to read app data: fine if you were copying or opening these files yourself, but malware also hides inside Windows programs", sigNote}}
		}
		if valid {
			return Verdict{Tier: config.TierWarn, Reasons: []string{"program inside the Windows folder that isn't from Microsoft", sigNote}}
		}
		if sig == nil || sig.NotItsDoing() {
			// (Not checked yet, or couldn't be for reasons that say nothing
			// about the file: a slow disk after an update, ABA too busy.
			// Where only administrators can put a program, that's not held
			// against it.)
			return Verdict{Tier: config.TierWarn, Reasons: []string{"program inside the Windows folder", sigNote}}
		}
		return Verdict{Tier: config.TierCritical, Reasons: []string{"unsigned program inside the Windows folder (" + shortDir(image) + "): everything Windows ships is signed", sigNote}}
	case locProgramFiles:
		if valid {
			return Verdict{Tier: config.TierInfo, Reasons: []string{"installed program (Program Files)", sigNote}}
		}
		// Being in Program Files alone vouches for nothing: a stealer
		// given administrator rights puts itself there (see installed.go).
		// (Only once its signature is known not to check out: before
		// that, and when the check was slow for reasons that say nothing
		// about the file, it's what it was.)
		if sig != nil && !sig.NotItsDoing() {
			if v, ok := c.byInstall(image, name, pid, sig, sigNote); ok {
				return v
			}
		}
		return Verdict{Tier: config.TierWarn, Reasons: []string{"unsigned program in Program Files", sigNote}}
	default:
		if valid {
			return Verdict{Tier: config.TierWarn, Reasons: []string{"signed program running from a user-writable folder", sigNote}}
		}
		return Verdict{Tier: config.TierCritical, Reasons: []string{"unsigned program running from a user-writable folder (" + shortDir(image) + "): typical of stealers", sigNote}}
	}
}

var (
	globMu    sync.Mutex
	globCache = map[string]*regexp.Regexp{}
)

// Glob matches a Windows path pattern case-insensitively: '*' within a path
// segment, '**' across segments, '?' one character.
func Glob(pattern, path string) bool {
	globMu.Lock()
	re, ok := globCache[pattern]
	globMu.Unlock()
	if !ok {
		var b strings.Builder
		b.WriteString("(?i)^")
		p := strings.ReplaceAll(pattern, "/", `\`)
		for i := 0; i < len(p); i++ {
			switch {
			case strings.HasPrefix(p[i:], "**"):
				b.WriteString(`.*`)
				i++
			case p[i] == '*':
				b.WriteString(`[^\\]*`)
			case p[i] == '?':
				b.WriteString(`[^\\]`)
			default:
				b.WriteString(regexp.QuoteMeta(string(p[i])))
			}
		}
		b.WriteString("$")
		re = regexp.MustCompile(b.String())
		globMu.Lock()
		globCache[pattern] = re
		globMu.Unlock()
	}
	return re.MatchString(strings.ReplaceAll(path, "/", `\`))
}

var versionRun = regexp.MustCompile(`\d+(?:[.\-_]\d+)+`)

// GeneralizePath turns version-specific paths into a stable ignore pattern, e.g.
// ...\Discord\app-1.0.9172\Discord.exe -> ...\Discord\app-*\Discord.exe
func GeneralizePath(image string) string {
	segs := strings.Split(image, `\`)
	for i := 0; i < len(segs)-1; i++ { // keep the file name exact
		segs[i] = versionRun.ReplaceAllString(segs[i], "*")
	}
	return strings.Join(segs, `\`)
}

// byOrigin lets an operating system judge a reader by more than its own
// program, ahead of the rules in classify.go. On Windows who signed the
// program mostly settles it; what's looked at besides is whether a coding
// agent is behind the read, or someone typing at a terminal (see
// agents_windows.go), and, for Git's tools, what started them (see
// gitTool).
func (c *Classifier) byOrigin(image, name string, pid uint32, sig *provenance.Result, sigNote string) (Verdict, bool) {
	if v, ok := c.byAgent(image, pid, sig); ok {
		return v, true
	}
	if v, ok := c.byTyped(image, name, pid, sig, sigNote); ok {
		return v, true
	}
	if c.gitTool(image) {
		return c.byLauncher(name, pid, Bait{}, sigNote)
	}
	return Verdict{}, false
}

// gitTool reports whether image is one of Git for Windows' bash and tools
// (cat, grep, find… in Git\usr\bin), where Git installs them in Program
// Files. They carry no signature and read whatever they're told, so where
// they are says nothing about who is behind a read: like a runtime, one is
// judged by what started it (byLauncher). A stealer in your Temp folder
// that has Git's cat read your passwords is critical; Git's cat on its
// own is a warning, as an unsigned program in Program Files is.
func (c *Classifier) gitTool(image string) bool {
	return inGit(image) && strings.Contains(strings.ToLower(image), `\git\usr\bin\`) && c.Env.locate(image, 1) == locProgramFiles
}

// LooksFirst reports whether image is a program that, before it opens a
// file to read it, opens it once to look at it (its permissions): Git's
// bash and tools, like everything built on Cygwin, which makes Windows
// permissions look like Unix ones. That first look takes the bait's
// instant guard down for a moment (see package instant), and the read
// right after it goes through unpaused: so the look is judged as the read
// it's about to be (see engine's DecideLookWhy).
func (c *Classifier) LooksFirst(image string) bool { return c.gitTool(image) }

// forgetTraces: nothing about readers is kept on Windows (see TrustAgents).
func forgetTraces() {}

// sweepsAllowed reports whether the operating system's rules let this reader
// go through many apps' data (besides builtinIgnore and your own rules): a
// coding agent at work (see agents_windows.go).
func (c *Classifier) sweepsAllowed(image string, pid uint32) bool {
	_, ok := c.byAgent(image, pid, nil)
	return ok // (not a command typed at a terminal: see byTyped)
}

// sweepsKnown: sweepsAllowed for what reads everything as its job, not
// because of who started it. Here that's only a coding agent's: none.
func (c *Classifier) sweepsKnown(image string, pid uint32) bool { return false }

// sameStart lets an operating system add to what a rule pinned to a command
// line (or a folder) requires: that it was started the way it was when you
// trusted it. Nothing more is asked here.
func (c *Classifier) sameStart(r config.IgnoreRule, pid uint32) bool { return true }

// SweepTrustable reports whether a reader that went through several apps'
// data may be trusted permanently by its exact command line (a scheduled
// backup). Not here: see trust.Rule.
func SweepTrustable(image string) bool { return false }

// systemFileManagers: see FileManager.
var systemFileManagers = []string{`%SystemRoot%\explorer.exe`}

// SystemModule reports whether a DLL loaded in a program is Windows' own,
// from where it is alone: directly in System32 or SysWOW64, or in the side-
// by-side store or the .NET Framework's folders, which only Windows' own
// installer can change. (Not anywhere in the Windows folder: a few of its
// subfolders can be written without admin rights, even under System32.)
// Anything else is judged by its signature.
func (c *Classifier) SystemModule(path string) bool {
	w := c.Env.WinDir
	if w == "" || path == "" {
		return false
	}
	dir := filepath.Dir(path)
	return paths.Same(dir, filepath.Join(w, "System32")) || paths.Same(dir, filepath.Join(w, "SysWOW64")) ||
		paths.Under(path, filepath.Join(w, "WinSxS")) || paths.Under(path, filepath.Join(w, "Microsoft.NET")) ||
		paths.Under(path, filepath.Join(w, "assembly"))
}

// toolName is the name a program goes by for what kind of program it is
// (see rules_linux.go): its file's own here.
func toolName(name string) string {
	if !runtimes[name] && !lolbins[name] {
		// (A runtime by its versioned name: the Windows Store's
		// python3.12.exe behind the python.exe alias, node22.exe: see
		// versionless.)
		if b := versionless(name); b != "" && runtimes[b] {
			return b
		}
	}
	return name
}

// A signed scripting runtime (javaw.exe, python.exe, node.exe…) reading a
// bait says nothing by itself: the program is the script it runs. When that
// script isn't where downloads land (see DroppedScript), what started the
// runtime may still give it away. Stealers dressed up as games, movie apps
// and tools install themselves per user, unsigned, into AppData, bring a
// signed Java or Python with them, and have it run their code (issue #101:
// HappnMovie.exe in AppData\Local\Programs starting a bundled javaw.exe on
// a jar in AppData\Local\java). The people who run Java, Python or Node
// themselves start them from a terminal, an editor, Explorer or a signed
// launcher (Minecraft's, an IDE's), or from Program Files.

// goBetweens are Windows' own consoles and shells that pass a start on (a
// batch file, a one-line command): what started them is what started the
// runtime. Only the real ones, where only administrators can put them: a
// copy elsewhere is a launcher like any other.
var goBetweens = set("cmd.exe", "conhost.exe", "powershell.exe", "pwsh.exe")

// shimDirs are where package managers and developer shells keep small
// stand-in programs that only start the real runtime or tool (Scoop's and
// Chocolatey's shims, Volta's and mise's, the bash and sh of Git for Windows
// and MSYS2): unsigned and in your own folders, but go-betweens, not
// launchers.
var shimDirs = []string{
	`\scoop\shims\`, `\chocolatey\bin\`, `\volta\bin\`, `\mise\shims\`,
	`\git\usr\bin\`, `\git\bin\`, `\msys64\usr\bin\`, `\cygwin64\bin\`, `\cygwin\bin\`,
}

// pythons are the runtimes that pip's and uv's script launchers start.
var pythons = set("python.exe", "pythonw.exe")

// maxGoBetweens caps how many go-betweens are looked through.
const maxGoBetweens = 4

// byLauncher judges a validly signed runtime by the program that started it
// (its launcher: the first one up its chain that isn't a go-between): one
// with no valid signature in a folder you can write to makes the read
// critical. Anything less clear-cut says nothing (false): the launcher
// can't be told (it has exited and ABA's record of what started what can't
// say for sure, see Ancestors), it's signed, it's in Program Files or the
// Windows folder (only an administrator can have put it there), it's a
// script launcher pip or uv made, or one of your rules trusts it.
//
// A launcher that has exited is judged by its file, as one still running
// is (a fake app that starts Java and closes, or Java that restarts itself
// as administrator and leaves: issue #101). A launcher whose signature
// couldn't be checked in time counts as not signed, as it would reading the
// bait itself from a folder you can write to (see byLocation): no reason to
// let it go; so does one whose file is gone.
func (c *Classifier) byLauncher(name string, pid uint32, bait Bait, sigNote string) (Verdict, bool) {
	if c.Ancestors == nil || c.Verify == nil {
		return Verdict{}, false
	}
	var through []string
	runtimePIDs := []uint32{pid} // the runtimes on the way, for script launchers
	unsure := false              // past a link only the record's start reports name (procinfo.ReportOnly)
	for _, a := range c.Ancestors(pid) {
		if a.Image == "" || !strings.Contains(a.Image, `\`) {
			return Verdict{}, false // can't see it
		}
		if procinfo.ReportOnly(a) {
			unsure = true
		}
		n := toolName(strings.ToLower(filepath.Base(a.Image)))
		loc := c.Env.locate(a.Image, a.PID)
		if v, ok := c.bySkipPrompt(name, a, n, loc, through, sigNote); ok {
			return v, true
		}
		if autoElevateHost(n) && c.windowsOwn(a.Image) {
			// A runtime is never what these start themselves (see
			// autoElevate): it was put there, to skip the prompt.
			return Verdict{Tier: config.TierCritical, Evasion: true, Privilege: filepath.Base(a.Image), Reasons: []string{
				c.trickWhy(name, filepath.Base(a.Image), through, "a part of Windows that runs as administrator without asking you, which malware tricks into starting its own programs ("+c.hijackedBy(n)+")"),
				sigNote}}, true
		}
		between, sig := c.passesOn(a.Image, n, loc)
		if !between && loc == locUserWritable && c.scriptLauncher(a.Image, runtimePIDs) {
			// A script launcher pip or uv made only starts Python: what
			// started it is what started the runtime.
			between = true
		}
		if between {
			if sig != nil && !a.Exited {
				// (One that has exited has no command line to ask about:
				// its PID may be someone else's now.)
				runtimePIDs = append(runtimePIDs, a.PID)
			}
			if len(through) == maxGoBetweens {
				return Verdict{}, false
			}
			through = append(through, n)
			continue
		}
		v, ok := c.judgeLauncher(name, a, loc, sig, through, runtimePIDs, bait, sigNote)
		if ok && unsure {
			// What started it is only the record's start reports' word: the
			// read is still the reader's own (critical, as it would be),
			// but that program is only named: not blamed, frozen or cut
			// off (Verdict.Starter, ExitedStarter stay nil).
			v.Starter, v.ExitedStarter = nil, nil
			v.Reasons = append(v.Reasons, c.unconfirmedStarter(a))
		}
		return v, ok
	}
	return Verdict{}, false // started by something that has exited, or by nothing ABA can see
}

// skipPrompt are the parts of Windows that run a program as administrator
// without asking you first, when a program running as you asks them to
// (Windows trusts its own components to elevate silently): by the AppID
// Windows' COM surrogate is started with (dllhost.exe /Processid:{…}; for
// two of them not their CLSID, noted). Each AppID hosts that one class
// alone (checked on Windows 11 24H2). Malware has them start its code to skip the
// administrator prompt, as UACMe (github.com/hfiref0x/UACME) lists them:
// the ones that start a program the caller names. BigoApp's Java restarts
// itself through CMSTPLUA (issue #101). What these start in normal use is a
// Windows program (Connection Manager's tools, the colour calibration
// tool, the firewall's settings), never a script runtime.
//
// Only these: plenty of other Windows components run in a COM surrogate,
// elevated too (an installer's, a driver tool's), and start programs for
// good reasons. A runtime started by one of those stays judged as before.
var skipPrompt = map[string]string{
	"{3E5FC7F9-9A51-4367-9063-A120244FBEC7}": "CMSTPLUA",              // ICMLuaUtil::ShellExec (UACMe 41, 43)
	"{D2E7041B-2927-42FB-8E9F-7CE93B6DC937}": "ColorDataProxy",        // IColorDataProxy::LaunchDccw (UACMe 43)
	"{6571503D-D0FB-4D98-BBC3-1FBB2B3F344E}": "FwCplLua",              // CLSID {752438CB-…}: IFwCplLua::LaunchAdvancedUI (UACMe 42, 66)
	"{BD54C901-076B-434E-B6C7-17C531F4AB41}": "EditionUpgradeManager", // CLSID {17CCA47D-…}: IEditionUpgradeManager (UACMe 58)
	"{E9495B87-D950-4AB5-87A5-FF6D70BF3E90}": "SecurityCenter",        // IWscAdmin (UACMe 65)
}

// Surrogate reports whether image is Windows' COM surrogate (dllhost.exe),
// whose command line says which component it hosts: the network record
// keeps it, and the engine reads it for a running one (see bySkipPrompt).
func Surrogate(image string) bool {
	return strings.EqualFold(filepath.Base(image), "dllhost.exe")
}

// surrogateHosts is the AppID in a COM surrogate's command line
// (dllhost.exe /Processid:{…}), upper case; "" if there's none.
func surrogateHosts(cmdline string) string {
	for _, arg := range cmdargs.Windows(cmdline) {
		if len(arg) > len("/processid:") && strings.EqualFold(arg[:len("/processid:")], "/processid:") {
			return strings.ToUpper(arg[len("/processid:"):])
		}
	}
	return ""
}

// bySkipPrompt judges a runtime (name) up whose chain a (named n, at loc)
// is Windows' own COM surrogate hosting one of skipPrompt: then it was
// started through a way around the administrator prompt that only malware
// takes, and a read of a bait is critical (through: the go-betweens and
// runtimes on the way). The surrogate must be Windows' own (System32 or
// SysWOW64, signed by Microsoft), and what it hosts known: from its command
// line, read while it ran (procinfo.Ancestor.CmdLine). Not known (it
// couldn't be read in time, or an older ABA's record): nothing is assumed.
func (c *Classifier) bySkipPrompt(name string, a procinfo.Ancestor, n string, loc location, through []string, sigNote string) (Verdict, bool) {
	if n != "dllhost.exe" || loc != locSystem || a.CmdLine == "" {
		return Verdict{}, false
	}
	dir := filepath.Dir(a.Image)
	if !paths.Same(dir, filepath.Join(c.Env.WinDir, "System32")) && !paths.Same(dir, filepath.Join(c.Env.WinDir, "SysWOW64")) {
		return Verdict{}, false
	}
	what := skipPrompt[surrogateHosts(a.CmdLine)]
	if what == "" {
		return Verdict{}, false
	}
	sig := c.Verify(a.Image)
	if !sig.Valid || !osVendor(sig.Signer) {
		return Verdict{}, false
	}
	by := ""
	if len(through) > 0 {
		by = " (by way of " + strings.Join(through, ", ") + ")"
	}
	return Verdict{Tier: config.TierCritical, Reasons: []string{
		name + " was started through " + what + by + ", a part of Windows that malware uses to get administrator rights without the prompt (dllhost.exe /Processid:" + surrogateHosts(a.CmdLine) + "): nothing you start yourself goes that way",
		sigNote}}, true
}

// passesOn reports whether image (named n, at loc) only passes a start on,
// so what started it is the launcher (see goBetweens, shimDirs): Windows'
// own consoles, package managers' shims, and another runtime that's validly
// signed itself (py.exe to python.exe, a venv's python.exe to the one it
// was made from, java.exe to javaw.exe, Java restarting itself as
// administrator). For a runtime, sig is its signature (whichever way).
func (c *Classifier) passesOn(image, n string, loc location) (between bool, sig *provenance.Result) {
	switch {
	case goBetweens[n] && (loc == locSystem || loc == locProgramFiles):
		return true, nil
	case c.shim(image):
		return true, nil
	case autoElevateHost(n) && loc == locSystem:
		// (Windows running what your registry told it to, as
		// administrator: what started it is what's behind it.)
		return true, nil
	case runtimes[n]:
		s := c.Verify(image)
		return s.Valid, &s
	}
	return false, nil
}

// PassesOn reports whether the program image only passes a start on, as
// the launcher rule looks past it (see byLauncher): the engine, freezing
// what started a critical reader, looks past one that has exited too.
func (c *Classifier) PassesOn(image string) bool {
	if image == "" || c.Verify == nil {
		return false
	}
	between, _ := c.passesOn(image, toolName(strings.ToLower(filepath.Base(image))), c.Env.locate(image, 0))
	return between
}

func (c *Classifier) judgeLauncher(name string, a procinfo.Ancestor, loc location, sig *provenance.Result, through []string, runtimePIDs []uint32, bait Bait, sigNote string) (Verdict, bool) {
	if loc != locUserWritable {
		return Verdict{}, false
	}
	if sig == nil {
		s := c.Verify(a.Image)
		sig = &s
	}
	if sig.Valid {
		return Verdict{}, false
	}
	pid := a.PID
	if a.Exited {
		pid = 0 // (its PID may be someone else's: a rule pinned to its command line can't be checked)
	}
	for _, r := range c.Ignore {
		if c.ruleMatches(r, a.Image, pid, bait.ID, sig.Signer, true) {
			return Verdict{}, false // you trust the program that started it
		}
	}
	what := "an unsigned program"
	switch {
	case sig.Signed:
		what = "a program whose signature doesn't check out"
	case sig.Unknown:
		what = "a program whose signature ABA couldn't check in time"
	case a.Exited && strings.HasPrefix(sig.Error, "not checked: "):
		// (Its file deleted, most likely: a fake app cleaning up after itself.)
		what = "a program ABA couldn't check any more (taken as unsigned)"
	}
	by := filepath.Base(a.Image)
	if len(through) > 0 {
		by += " (through " + strings.Join(through, ", ") + ")"
	}
	if a.Exited {
		by += ", which has exited"
	}
	v := Verdict{Tier: config.TierCritical, Reasons: []string{
		name + " was started by " + by + ", " + what + " in " + userFolder(a.Image) + " (" + shortDir(a.Image) + "): typical of stealers disguised as games, movie apps and tools",
		sigNote, filepath.Base(a.Image) + ": " + sig.String()}}
	if a.Exited {
		// (Found in ABA's record of process starts: see Verdict.ExitedStarter.)
		s := a
		v.ExitedStarter = &s
	} else if a.PID != 0 && a.CreateTime != 0 {
		s := a
		v.Starter = &s // (see Verdict.Starter)
	}
	return v, true
}

// shim reports whether image is one of the stand-ins in shimDirs.
func (c *Classifier) shim(image string) bool {
	p := strings.ToLower(image)
	for _, d := range shimDirs {
		if strings.Contains(p, d) {
			return true
		}
	}
	return false
}

// scriptLauncher reports whether launcher is a script launcher that pip,
// pipx or uv made for a Python tool (black.exe, jupyter.exe): an unsigned
// program in your folders whose only job is to start Python on the script
// inside it, so Python is told to run the launcher's own file. (Or, for
// older setuptools launchers, the <name>-script.py next to it.) It's looked
// past, to what started it (byLauncher). Only where those tools put their
// launchers (a Scripts folder, or .local\bin for pipx and uv), never one
// that was downloaded (they're made on this PC), and never with a Python
// sitting where downloads land.
func (c *Classifier) scriptLauncher(launcher string, runtimePIDs []uint32) bool {
	if c.CommandLine == nil || !launcherDir(launcher) {
		return false
	}
	if c.Downloaded != nil && c.Downloaded(launcher) {
		return false
	}
	stem := strings.TrimSuffix(strings.ToLower(filepath.Base(launcher)), ".exe")
	for _, pid := range runtimePIDs {
		args := cmdargs.Windows(c.CommandLine(pid))
		if len(args) == 0 || !pythons[strings.ToLower(filepath.Base(args[0]))] || inDropZone(args[0]) {
			continue
		}
		script := pythonScript(args[1:])
		if script == "" {
			continue
		}
		if paths.Same(script, launcher) {
			return true
		}
		b := strings.ToLower(filepath.Base(script))
		if paths.Same(filepath.Dir(script), filepath.Dir(launcher)) && (b == stem+"-script.py" || b == stem+"-script.pyw") {
			return true
		}
	}
	return false
}

// launcherDir reports whether launcher is where pip, venv and conda (a
// Scripts folder) or pipx and uv (.local\bin in your profile) put the
// script launchers they make.
func launcherDir(launcher string) bool {
	dir := strings.ToLower(filepath.Dir(launcher))
	return filepath.Base(dir) == "scripts" || strings.HasSuffix(dir, `\.local\bin`)
}

// inDropZone reports whether path is in one of the dropZones.
func inDropZone(path string) bool {
	p := strings.ToLower(strings.ReplaceAll(path, "/", `\`))
	for _, z := range dropZones {
		if strings.Contains(p, z.seg) {
			return true
		}
	}
	return false
}

// pythonScript is the script a Python command line runs ("" for -c or -m).
func pythonScript(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-c" || a == "-m" || strings.HasPrefix(a, "-c") || strings.HasPrefix(a, "-m"):
			return ""
		case a == "-X" || a == "-W" || a == "--check-hash-based-pycs":
			i++ // takes the next argument
		case a == "-" || a == "--":
			if a == "--" && i+1 < len(args) {
				return args[i+1]
			}
			return ""
		case strings.HasPrefix(a, "-"):
		default:
			return a
		}
	}
	return ""
}

// userFolder names the kind of folder you can write to that path is in,
// for a sentence ("your AppData folder").
func userFolder(path string) string {
	p := strings.ToLower(path)
	switch {
	case strings.Contains(p, `\appdata\local\temp\`) || strings.Contains(p, `\windows\temp\`):
		return "your Temp folder"
	case strings.Contains(p, `\downloads\`):
		return "your Downloads folder"
	case strings.Contains(p, `\desktop\`):
		return "your Desktop"
	case strings.Contains(p, `\appdata\`):
		return "your AppData folder"
	case strings.Contains(p, `\programdata\`):
		return "the ProgramData folder (anyone can write there)"
	case strings.Contains(p, `\users\`):
		return "your user folder"
	}
	return "a folder you can write to"
}

// PinPath is a program's path for a rule pinned by its fingerprint: its
// own (only Linux sees programs through a container's view: toolbox_linux.go).
func PinPath(image string) string { return image }

// LiveView: a container program's file through a process that still runs
// (only Linux sees programs through a container's view: toolbox_linux.go).
func LiveView(pid uint32, image string) string { return "" }

// unconfirmedStarter says a program up the chain is named only on ABA's
// record's start reports: why it isn't confirmed (the kernel's own record
// of process starts wasn't running, or doesn't say so), and that nothing
// was done to it. The same words as the engine's other traps.
func (c *Classifier) unconfirmedStarter(a procinfo.Ancestor) string {
	what := filepath.Base(a.Image)
	if a.PID != 0 {
		what = fmt.Sprintf("%s (pid %d)", what, a.PID)
	}
	why := "the system's own record of program starts doesn't confirm it"
	if c.StartsUnchecked != nil && c.StartsUnchecked() {
		why = "the system's own record of program starts wasn't running, so ABA couldn't check it"
	}
	return "what started it, unconfirmed: ABA's record of program starts names " + what + ", but " + why + ". Named only: nothing was done to it"
}
