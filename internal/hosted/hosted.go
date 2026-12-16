// Package hosted works out what a Windows host program was told to run.
//
// When ABA catches rundll32.exe, regsvr32.exe, mshta.exe, wscript.exe,
// cscript.exe or PowerShell, the program itself is Windows' own and signed
// by Microsoft: that says nothing. The same goes for a script runtime
// (python.exe, node.exe, AutoIt…) running a script. (On macOS and Linux:
// classify.HostedScript.) What matters is the DLL, script or code it
// was told to run, which is written in its command line. Find reads it from
// there the way Windows would: quoted and unquoted paths, rundll32's
// "dll,Entry" and "#ordinal" forms, names Windows looks up in its own
// folders, paths relative to the folder the program runs in, COM objects by
// CLSID, and code written straight into the command line.
//
// The parsing here is pure (it's tested on every system); what it needs to
// know about the machine (does this file exist, which DLL a CLSID names)
// comes in through Env. Find never opens a file: Env.IsFile is expected to
// ask for attributes only, and anything on another computer (a UNC or WebDAV
// path, a URL) or that isn't a plain path on a drive (a device, a pipe) is
// reported as written and never looked at.
package hosted

import (
	"encoding/base64"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	cmdargs "github.com/vulnix0x4/a-better-antivirus/internal/cmdline"
)

// Kinds of payload.
const (
	KindDLL    = "dll"    // a DLL it ran (rundll32, regsvr32)
	KindCPL    = "cpl"    // a Control Panel add-on (a DLL) shell32 ran for it
	KindScript = "script" // a script file (wscript, cscript, PowerShell -File, an .hta, a scriptlet)
	KindFile   = "file"   // a file a Windows DLL was told to open or start (url.dll,FileProtocolHandler x)
	KindCode   = "code"   // code written into the command line itself (javascript:, -EncodedCommand)
	KindURL    = "url"    // something on the internet it was told to run (not fetched)
	KindCOM    = "com"    // a COM object, by CLSID (rundll32 -sta)
)

// Limits on what's kept of attacker-chosen text.
const (
	maxCmdLine = 32 << 10 // Windows' own limit is 32767 characters
	maxCode    = 400      // characters of inline code kept
	maxField   = 1024     // characters of a path, URL or entry point kept
)

// Target is what the host program was told to run.
type Target struct {
	Kind string
	// Path is the file as Windows would find it (resolved), or the URL for
	// KindURL. For a file that couldn't be found, it's the name as written.
	Path string
	// Entry is the function rundll32 was told to call ("Start", "#1").
	Entry string
	// Via is the Windows DLL and function that ran or opened the file for
	// it ("shell32.dll,Control_RunDLL").
	Via string
	// Code is the inline code (KindCode), shortened.
	Code  string
	CLSID string
	// Remote: the path is on another computer (UNC, WebDAV) or isn't a plain
	// path on a drive: nothing was looked at.
	Remote bool
	// Missing: it isn't where Windows would look (deleted since, or the
	// name was never a file).
	Missing bool
	// Unchecked: worked out from the command line alone, without looking
	// for the file (Env.IsFile nil): a bare name stays a bare name.
	Unchecked bool
	// Skip says, in words, why the file couldn't be placed ("" when it
	// could): a COM registration naming a folder of the person's own
	// settings that ABA can't work out.
	Skip string
	// LinkedBefore is a PATH folder searched before the one the file was
	// found in that's a link ABA didn't follow: Windows may have run a
	// file of that name from there instead.
	LinkedBefore string
}

// Env is what Find needs to know about the machine and the process.
type Env struct {
	WinDir string // C:\Windows
	// HostDir is the folder of the host program (System32, or SysWOW64 for
	// a 32-bit one): Windows looks for a DLL there first.
	HostDir string
	// Cwd is the folder the process runs in ("" unknown).
	Cwd string
	// Path are the machine's PATH folders (searched last for a DLL).
	Path []string
	// IsFile reports whether path is an existing plain file. It must never
	// read it (it could be a bait), follow a link, wait on another program
	// or reach another computer. nil: don't look at all (Unchecked).
	IsFile func(path string) (found bool, skip string)
	// CLSID is the file registered for a COM class ("" unknown): its
	// InprocServer32 DLL, or with local its LocalServer32 program (that line
	// as registered, arguments and all). May be nil.
	CLSID func(clsid string, local bool) string
}

// Find works out what the host program image was told to run by cmdline.
// nil when image isn't a host program ABA knows, or the command line names
// nothing to run.
func Find(image, cmdline string, env Env) *Target {
	if len(cmdline) > maxCmdLine {
		cmdline = cmdline[:maxCmdLine]
	}
	if !utf8.ValidString(cmdline) {
		cmdline = strings.ToValidUTF8(cmdline, "\uFFFD")
	}
	var t *Target
	switch strings.ToLower(baseName(image)) {
	case "rundll32.exe":
		t = rundll32(cmdline, env)
	case "regsvr32.exe":
		t = regsvr32(cmdline, env)
	case "mshta.exe":
		t = mshta(cmdline, env)
	case "wscript.exe", "cscript.exe":
		t = wscript(cmdline, env)
	case "powershell.exe", "powershell_ise.exe":
		t = powershell(cmdline, env, false)
	case "pwsh.exe":
		t = powershell(cmdline, env, true)
	case "cmd.exe":
		t = batch(cmdline, env)
	default:
		if r, ok := runtimes[strings.ToLower(baseName(image))]; ok {
			t = runtimeScript(cmdline, env, r)
		}
	}
	if t != nil && env.IsFile == nil && t.Path != "" && !t.Remote && t.Kind != KindURL && t.Kind != KindCode && t.Skip == "" {
		t.Unchecked, t.Missing = true, false
	}
	if t != nil {
		t.Path = clip(t.Path, maxField)
		t.Entry = clip(t.Entry, maxField)
		t.Via = clip(t.Via, maxField)
		t.CLSID = clip(t.CLSID, maxField)
	}
	return t
}

// rest is the command line after the program's own name, which Windows
// programs parse themselves (rundll32 does, in its own way).
func rest(line string) string {
	_, r, _ := cmdargs.Program(line)
	return r
}

// nextArg takes one argument off s the C runtime's way (cmdline.Next).
func nextArg(s string) (arg, left string, ok bool) { return cmdargs.Next(s) }

// args splits s into its arguments (at most max).
func args(s string, max int) []string {
	var out []string
	for len(out) < max {
		a, left, ok := nextArg(s)
		if !ok {
			break
		}
		out = append(out, a)
		s = left
	}
	return out
}

// rundll32 reads "rundll32 <dll>,<entry> [args]" (also "<dll> <entry>"),
// "rundll32 -sta {CLSID}" and the javascript: trick.
func rundll32(cmdline string, env Env) *Target {
	r := rest(cmdline)
	if r == "" {
		return nil
	}
	if opt, left, _ := nextArg(r); strings.EqualFold(opt, "-sta") || strings.EqualFold(opt, "-localserver") ||
		strings.EqualFold(opt, "/sta") || strings.EqualFold(opt, "/localserver") {
		id, _, _ := nextArg(left)
		return com(strings.Trim(id, ","), env, strings.HasSuffix(strings.ToLower(opt), "localserver"))
	}
	// The DLL: in quotes, or up to the first comma, space or tab.
	var dll, after string
	if r[0] == '"' {
		if j := strings.IndexByte(r[1:], '"'); j >= 0 {
			dll, after = r[1:j+1], r[j+2:]
		} else {
			dll = r[1:]
		}
	} else if k := strings.IndexAny(r, ", \t"); k >= 0 {
		dll, after = r[:k], r[k:]
	} else {
		dll = r
	}
	if strings.TrimSpace(dll) == "" {
		return nil
	}
	// The function: after the comma (or the space), up to the next space.
	after = strings.TrimLeft(after, " \t")
	after = strings.TrimLeft(strings.TrimPrefix(after, ","), " \t")
	entry, argsLeft := after, ""
	if k := strings.IndexAny(after, " \t"); k >= 0 {
		entry, argsLeft = after[:k], strings.TrimLeft(after[k:], " \t")
	}
	entry = strings.Trim(entry, `",`)
	lowEntry := strings.ToLower(entry)

	// rundll32.exe javascript:"\..\mshtml,RunHTMLApplication ";document.write()…
	// The "DLL" is mshtml (the path collapses to it), the payload is the
	// script after it.
	if lowEntry == "runhtmlapplication" || codeScheme(scheme(dll)) {
		code := cmdline
		if i := strings.Index(strings.ToLower(cmdline), "runhtmlapplication"); i >= 0 {
			code = cmdline[i+len("runhtmlapplication"):]
		}
		return &Target{Kind: KindCode, Via: "mshtml.dll,RunHTMLApplication", Code: inline(strings.TrimLeft(code, ` "`))}
	}

	t := &Target{Kind: KindDLL, Entry: entry}
	t.at(library(dll, env))
	if t.Remote || t.Missing || t.Skip != "" || !inWindows(t.Path, env) {
		return t
	}
	// A Windows DLL: what it was told to run or open is the payload.
	via := baseName(t.Path) + "," + entry
	arg, _, _ := nextArg(argsLeft)
	arg = strings.Trim(arg, ",")
	switch {
	case lowEntry == "control_rundll" || lowEntry == "control_rundllasuser" || lowEntry == "control_rundllnofallback":
		// shell32.dll,Control_RunDLL foo.cpl[,@0[,tab]]
		if i := strings.IndexByte(arg, ','); i >= 0 {
			arg = arg[:i]
		}
		if arg == "" {
			return t
		}
		c := &Target{Kind: KindCPL, Via: via}
		c.at(library(arg, env))
		return c
	case strings.EqualFold(baseName(t.Path), "advpack.dll") && lowEntry == "registerocx",
		strings.EqualFold(baseName(t.Path), "ieadvpack.dll") && lowEntry == "registerocx":
		if arg == "" {
			return t
		}
		c := &Target{Kind: KindDLL, Via: via}
		c.at(library(arg, env))
		return c
	case lowEntry == "shellexec_rundll" || lowEntry == "shellexec_rundllw" || lowEntry == "fileprotocolhandler" ||
		lowEntry == "openurl" || lowEntry == "openurla" || lowEntry == "routethecall" || lowEntry == "launchapplication" ||
		lowEntry == "launchinfsection" || lowEntry == "launchinfsectionex" || lowEntry == "installhinfsection" ||
		lowEntry == "installscreensaver":
		if arg == "" {
			return t
		}
		if scheme(arg) == "http" || scheme(arg) == "https" || scheme(arg) == "ftp" {
			return &Target{Kind: KindURL, Path: arg, Via: via}
		}
		c := &Target{Kind: KindFile, Via: via}
		c.at(file(arg, env))
		return c
	}
	return t
}

// regsvr32 reads "regsvr32 [/u] [/s] [/n] [/i[:cmdline]] <dll>", including
// the scriptlet trick: "/i:http://…/x.sct scrobj.dll".
func regsvr32(cmdline string, env Env) *Target {
	var dll, install string
	for _, a := range args(rest(cmdline), 64) {
		if a == "" {
			continue
		}
		if a[0] == '/' || a[0] == '-' {
			opt := strings.ToLower(a[1:])
			if strings.HasPrefix(opt, "i:") {
				install = a[3:]
			}
			continue
		}
		if dll == "" {
			dll = a
		}
	}
	if dll == "" {
		return nil
	}
	t := &Target{Kind: KindDLL}
	t.at(library(dll, env))
	if install == "" || t.Remote || t.Missing || t.Skip != "" || !inWindows(t.Path, env) {
		return t
	}
	// A Windows DLL (scrobj.dll) told to install something: that's the payload.
	via := baseName(t.Path)
	switch sc := scheme(install); {
	case sc == "http" || sc == "https" || sc == "ftp":
		return &Target{Kind: KindURL, Path: install, Via: via}
	case codeScheme(sc):
		return &Target{Kind: KindCode, Code: inline(install), Via: via}
	}
	s := &Target{Kind: KindScript, Via: via}
	s.at(file(install, env))
	return s
}

// mshta reads "mshta <file.hta | URL | javascript:… | vbscript:…>".
func mshta(cmdline string, env Env) *Target {
	r := rest(cmdline)
	a, _, ok := nextArg(r)
	if !ok || a == "" {
		return nil
	}
	switch sc := scheme(a); {
	case codeScheme(sc):
		// The code can run on past this argument's end: keep the rest too.
		return &Target{Kind: KindCode, Code: inline(strings.TrimLeft(r, ` "`))}
	case sc == "http" || sc == "https" || sc == "ftp":
		return &Target{Kind: KindURL, Path: a}
	}
	if strings.HasPrefix(a, "{") {
		return com(a, env, false)
	}
	t := &Target{Kind: KindScript}
	t.at(file(strings.TrimPrefix(strings.TrimPrefix(a, "file:///"), "file://"), env))
	return t
}

// wscript reads "wscript [//options] <script> [args]".
func wscript(cmdline string, env Env) *Target {
	for _, a := range args(rest(cmdline), 64) {
		if a == "" || strings.HasPrefix(a, "//") {
			continue
		}
		t := &Target{Kind: KindScript}
		t.at(file(a, env))
		return t
	}
	return nil
}

// powershell reads -File (and, for pwsh, a first argument that isn't a
// parameter) and -EncodedCommand. Commands written out in -Command are
// left to the command line itself.
func powershell(cmdline string, env Env, pwsh bool) *Target {
	as := args(rest(cmdline), 128)
	for i := 0; i < len(as); i++ {
		a := as[i]
		if a == "" {
			continue
		}
		if !psParam(a) {
			if pwsh {
				return psFile(a, env)
			}
			// Windows PowerShell takes the rest as a command, and a command
			// that's a script's path (".\steal.ps1", "& 'x.ps1'") runs it.
			if (a == "&" || a == ".") && i+1 < len(as) {
				a = as[i+1]
			}
			if strings.HasSuffix(strings.ToLower(strings.Trim(a, `'"`)), ".ps1") {
				return psFile(strings.Trim(a, `'"`), env)
			}
			return nil
		}
		name := strings.ToLower(strings.TrimLeft(a, psDashes))
		if j := strings.IndexByte(name, ':'); j >= 0 {
			name = name[:j]
		}
		switch {
		case name == "":
			continue
		case name == "f" || (len(name) >= 2 && strings.HasPrefix("file", name)):
			if i+1 < len(as) {
				return psFile(as[i+1], env)
			}
			return nil
		case name == "e" || name == "ec" || (len(name) >= 2 && strings.HasPrefix("encodedcommand", name)):
			if i+1 < len(as) {
				return &Target{Kind: KindCode, Code: inline(decodePS(as[i+1]))}
			}
			return nil
		case name == "c" || (len(name) >= 2 && strings.HasPrefix("command", name)) || name == "cwa" || (len(name) >= 2 && strings.HasPrefix("commandwithargs", name)):
			return nil
		case psTakesValue(name):
			i++
		}
	}
	return nil
}

// runtime is how a script runtime's command line names its script: the
// first argument that isn't an option, or the value of file (php -f); an
// option in code (-c, -e) or module (-m) means it runs no file of its own;
// value options are followed by their value.
type runtime struct {
	value, code []string
	file        string
	slash       bool // options start with / too (AutoIt, AutoHotkey)
}

// runtimes are the script runtimes people install on Windows, which a
// stealer brings along or finds: python.exe C:\Users\…\Downloads\x.py.
var runtimes = func() map[string]runtime {
	py := runtime{value: []string{"-W", "-X", "--check-hash-based-pycs"}, code: []string{"-c", "-m"}}
	rb := runtime{value: []string{"-I", "-r", "-C", "-E"}, code: []string{"-e"}}
	ahk := runtime{slash: true}
	m := map[string]runtime{
		"python.exe": py, "pythonw.exe": py, "py.exe": py, "pyw.exe": py,
		"node.exe": {value: []string{"-r", "--require", "--import", "-C", "--conditions", "--title", "--env-file", "--input-type"}, code: []string{"-e", "--eval", "-p", "--print"}},
		"perl.exe": {value: []string{"-x"}, code: []string{"-e", "-E"}},
		"ruby.exe": rb, "rubyw.exe": rb,
		"php.exe":     {value: []string{"-c", "-d", "-z"}, code: []string{"-r", "-R", "-B", "-E"}, file: "-f"},
		"autoit3.exe": {slash: true, file: "/AutoIt3ExecuteScript"}, "autoit3_x64.exe": {slash: true, file: "/AutoIt3ExecuteScript"},
		"autohotkey.exe": ahk, "autohotkey64.exe": ahk, "autohotkeyu64.exe": ahk, "autohotkeyu32.exe": ahk, "autohotkey32.exe": ahk,
	}
	return m
}()

// runtimeScript reads the script a runtime was told to run.
func runtimeScript(cmdline string, env Env, r runtime) *Target {
	in := func(xs []string, a string) bool {
		for _, x := range xs {
			if strings.EqualFold(a, x) {
				return true
			}
		}
		return false
	}
	as := args(rest(cmdline), 128)
	for i := 0; i < len(as); i++ {
		a := as[i]
		opt, _, hasVal := strings.Cut(a, "=")
		switch {
		case a == "":
			continue
		case a == "-":
			return nil // (from its input)
		case r.file != "" && strings.EqualFold(opt, r.file):
			if hasVal {
				return psFile(a[len(opt)+1:], env)
			}
			if i+1 < len(as) {
				return psFile(as[i+1], env)
			}
			return nil
		case in(r.code, opt):
			return nil
		case in(r.value, opt):
			if !hasVal {
				i++
			}
		case a[0] == '-' || (r.slash && a[0] == '/'):
			// Another option (py.exe's -3.12, python's -u): its own.
			// A cluster with code in it (python -uc …) runs no file.
			for _, c := range r.code {
				if len(c) == 2 && len(a) > 2 && a[1] != '-' && strings.ContainsRune(a[1:], rune(c[1])) {
					return nil
				}
			}
		default:
			t := &Target{Kind: KindScript}
			t.at(file(a, env))
			return t
		}
	}
	return nil
}

// psDashes start a PowerShell parameter: PowerShell takes the en dash,
// em dash and horizontal bar for a hyphen too (a command line pasted from
// a web page), and Windows PowerShell a slash.
const psDashes = "-/\u2013\u2014\u2015"

func psParam(a string) bool {
	for _, d := range psDashes {
		if strings.HasPrefix(a, string(d)) {
			return true
		}
	}
	return false
}

func psFile(a string, env Env) *Target {
	if a == "-" || a == "" {
		return nil
	}
	t := &Target{Kind: KindScript}
	t.at(file(a, env))
	return t
}

// psTakesValue reports whether a PowerShell startup parameter (by any
// prefix PowerShell accepts) is followed by its value.
func psTakesValue(name string) bool {
	for _, p := range []struct {
		full string
		min  int
	}{
		{"executionpolicy", 2}, {"windowstyle", 1}, {"version", 1}, {"psconsolefile", 2}, {"outputformat", 1},
		{"inputformat", 2}, {"configurationname", 4}, {"workingdirectory", 2}, {"settingsfile", 2},
		{"custompipename", 2}, {"configurationfile", 14}, {"encodedarguments", 8},
	} {
		if len(name) >= p.min && strings.HasPrefix(p.full, name) {
			return true
		}
	}
	return name == "ep" || name == "ex" || name == "wd" || name == "of" || name == "if"
}

// decodePS decodes an -EncodedCommand value (base64 of UTF-16LE). What
// doesn't decode is kept as written.
func decodePS(s string) string {
	if len(s) > 4*maxCode*2 {
		s = s[:4*maxCode*2] // more than is ever shown
		s = s[:len(s)-len(s)%4]
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		if b, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "=")); err != nil {
			return s
		}
	}
	if len(b)%2 == 1 {
		b = b[:len(b)-1]
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return string(utf16.Decode(u))
}

// com is a COM object named by CLSID: the DLL registered for it (with
// local, the program registered to serve it), when known.
func com(id string, env Env, local bool) *Target {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil
	}
	t := &Target{Kind: KindCOM, CLSID: id}
	if !clsidLike(id) || env.CLSID == nil {
		return t
	}
	reg := strings.TrimSpace(env.CLSID(id, local))
	if local {
		// "C:\x\server.exe" -Embedding: the program, without its arguments.
		reg, _, _ = nextArg(reg)
	} else {
		reg = strings.Trim(reg, `"`)
	}
	switch {
	case reg == "":
	case strings.Contains(reg, "%"):
		// A folder of the person's own settings ABA couldn't work out.
		t.Path, t.Skip = reg, "it names a folder from the person's own settings that ABA couldn't work out"
	default:
		t.at(library(reg, env))
	}
	return t
}

func clsidLike(s string) bool {
	if len(s) != 38 || s[0] != '{' || s[37] != '}' {
		return false
	}
	for i, c := range s[1:37] {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
				return false
			}
		}
	}
	return true
}

// place is where a name was found to be.
type place struct {
	path            string
	remote, missing bool
	skip            string // why the search stopped there (a link in the way)
	linkedBefore    string // see Target.LinkedBefore
}

// at puts t's file at pl.
func (t *Target) at(pl place) {
	t.Path, t.Remote, t.Missing, t.LinkedBefore = pl.path, pl.remote, pl.missing, pl.linkedBefore
	if pl.skip != "" {
		t.Skip = pl.skip
	}
}

// library finds the DLL name the way LoadLibrary would: a path as written
// (relative ones from the folder it runs in), a bare name in the host's
// folder, System32, System, Windows, the folder it runs in, then PATH.
// Without an extension, ".dll" is added (a name ending in "." gets none).
// A folder where ABA can't tell (a link in the way) ends the search there:
// Windows might have found the file in it, so the next folder's file isn't
// necessarily the one.
func library(name string, env Env) place {
	name = strings.TrimSpace(strings.ReplaceAll(name, "/", `\`))
	if name == "" {
		return place{missing: true}
	}
	base := baseName(name)
	switch {
	case strings.HasSuffix(name, "."):
		name = strings.TrimSuffix(name, ".")
	case !strings.Contains(base, "."):
		name += ".dll"
	}
	if strings.ContainsAny(name, `\:`) {
		return file(name, env)
	}
	// A bare name: Windows' search order.
	sys := join(env.WinDir, "System32")
	dirs := []string{env.HostDir, sys, join(env.WinDir, "System"), env.WinDir, env.Cwd}
	first := len(dirs) // where PATH's folders start
	dirs = append(dirs, env.Path...)
	seen := map[string]bool{}
	var pathSkip place // a PATH folder ABA couldn't look in
	for i, d := range dirs {
		if d == "" || seen[strings.ToLower(d)] {
			continue
		}
		seen[strings.ToLower(d)] = true
		p, remote := local(join(d, name))
		if remote || env.IsFile == nil {
			continue
		}
		switch found, skip := env.IsFile(p); {
		case found && pathSkip.skip != "":
			return place{path: p, linkedBefore: dirOf(pathSkip.path)}
		case found:
			return place{path: p}
		case skip != "" && i >= first:
			// A PATH folder that's a link (Oracle Java's javapath is a
			// junction): hardly the DLL's place; the search goes on, and
			// it's said only if the DLL turns up nowhere else.
			if pathSkip.skip == "" {
				pathSkip = place{path: p, skip: skip}
			}
		case skip != "":
			return place{path: p, skip: skip}
		}
	}
	if pathSkip.skip != "" {
		return pathSkip
	}
	return place{path: name, missing: env.IsFile != nil}
}

// file finds a file named as written: absolute, or relative to the folder
// the program runs in.
func file(name string, env Env) place {
	name = strings.TrimSpace(strings.ReplaceAll(name, "/", `\`))
	if name == "" {
		return place{missing: true}
	}
	full := name
	switch {
	case strings.HasPrefix(name, `\\`):
		// UNC, device or long path: see local.
	case len(name) >= 2 && name[1] == ':' && isLetter(name[0]):
		if len(name) == 2 || name[2] != '\\' {
			// "C:foo.dll": relative to that drive's current folder; ours
			// when it's the same drive, else its root.
			if len(env.Cwd) >= 2 && strings.EqualFold(env.Cwd[:2], name[:2]) {
				full = join(env.Cwd, name[2:])
			} else {
				full = name[:2] + `\` + name[2:]
			}
		}
	case strings.HasPrefix(name, `\`):
		if len(env.Cwd) >= 2 && env.Cwd[1] == ':' {
			full = env.Cwd[:2] + name // root of the current drive
		} else {
			return place{path: name, missing: true}
		}
	default:
		if env.Cwd == "" {
			return place{path: name, missing: true}
		}
		full = join(env.Cwd, name)
	}
	p, remote := local(full)
	if remote {
		return place{path: clean(full), remote: true}
	}
	if env.IsFile == nil {
		return place{path: p} // (not looked for: Find marks it Unchecked)
	}
	found, skip := env.IsFile(p)
	return place{path: p, missing: !found && skip == "", skip: skip}
}

// local turns p into a plain path on a drive ("C:\…", "..", "." folded
// away the way Windows does), or reports it isn't one: a UNC or WebDAV path
// (another computer), a device, a pipe.
func local(p string) (string, bool) {
	switch {
	case strings.HasPrefix(p, `\\?\`) || strings.HasPrefix(p, `\\.\`):
		q := p[4:]
		if len(q) >= 3 && q[1] == ':' && q[2] == '\\' && isLetter(q[0]) {
			return clean(q), false
		}
		return p, true // \\?\UNC\…, \\.\pipe\…, \\?\GLOBALROOT\…
	case strings.HasPrefix(p, `\??\`):
		q := p[4:]
		if len(q) >= 3 && q[1] == ':' && q[2] == '\\' && isLetter(q[0]) {
			return clean(q), false
		}
		return p, true
	case strings.HasPrefix(p, `\\`):
		return p, true
	case len(p) >= 3 && p[1] == ':' && p[2] == '\\' && isLetter(p[0]):
		return clean(p), false
	}
	return p, true
}

// clean folds "." and ".." in a drive path the way Windows does (never
// above the drive's root) and drops doubled separators and the trailing
// dots and spaces Windows ignores in a name.
func clean(p string) string {
	if len(p) < 3 || p[1] != ':' {
		return p
	}
	drive := p[:2]
	var parts []string
	segs := strings.Split(p[3:], `\`)
	for i, s := range segs {
		switch s {
		case "", ".":
			continue
		case "..":
			if len(parts) > 0 {
				parts = parts[:len(parts)-1]
			}
			continue
		}
		if i == len(segs)-1 {
			// Windows ignores trailing dots and spaces in a file's name.
			if s = strings.TrimRight(s, ". "); s == "" {
				continue
			}
		}
		parts = append(parts, s)
	}
	return drive + `\` + strings.Join(parts, `\`)
}

// inWindows reports whether p is in the Windows folder (or below it).
func inWindows(p string, env Env) bool {
	if env.WinDir == "" {
		return false
	}
	w := strings.ToLower(strings.TrimRight(env.WinDir, `\`)) + `\`
	return strings.HasPrefix(strings.ToLower(p), w)
}

// scheme is the lower-cased URL scheme s starts with ("" none). A drive
// letter isn't one.
func scheme(s string) string {
	s = strings.TrimLeft(s, ` "'`)
	i := strings.IndexByte(s, ':')
	if i < 2 {
		return ""
	}
	sc := strings.ToLower(s[:i])
	for _, c := range sc {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.') {
			return ""
		}
	}
	return sc
}

// codeScheme reports whether a URL scheme is code to run, not a place.
func codeScheme(sc string) bool {
	return sc == "javascript" || sc == "vbscript" || sc == "jscript" || sc == "about" || sc == "mocha" || sc == "livescript"
}

// inline shortens code written into a command line to what's shown.
func inline(s string) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) <= maxCode {
		return s
	}
	return clip(s, maxCode) + "…"
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func join(dir, name string) string {
	if dir == "" {
		return name
	}
	return strings.TrimRight(dir, `\`) + `\` + name
}

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

func dirOf(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[:i]
	}
	return p
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// Host reports whether image is a host program Find knows how to read.
func Host(image string) bool {
	switch strings.ToLower(baseName(image)) {
	case "rundll32.exe", "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe", "powershell.exe", "powershell_ise.exe", "pwsh.exe", "cmd.exe":
		return true
	}
	_, ok := runtimes[strings.ToLower(baseName(image))]
	return ok
}

// Absolute reports whether p is a full path on a drive ("C:\…").
func Absolute(p string) bool {
	return len(p) >= 3 && p[1] == ':' && p[2] == '\\' && isLetter(p[0])
}
