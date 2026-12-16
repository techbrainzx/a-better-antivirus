// Package pasted tells, after a catch, whether the caught program came from
// a command someone entered by hand: the paste scam (often called ClickFix).
// A fake "verify you are human" or "fix this error" page puts a command on
// the clipboard and tells the person to press Win+R, Ctrl+V, Enter (or to
// paste it into File Explorer's address bar; on a Mac or Linux, into a
// terminal). The person runs the downloader themselves.
//
// ABA never watches the clipboard and never warns at paste time: this only
// tells the story afterwards, on a real match, and says no more than it
// knows.
//
//   - Windows: the program the desktop shell (explorer.exe) started, up the
//     caught program's chain, is a command interpreter or script host whose
//     command line matches one of the newest entries of the Run box's
//     history (or the address bar's) of the person whose desktop it is.
//     Neither history says whether it was typed or pasted: "entered".
//   - macOS, Linux: the program a terminal's interactive shell started, up
//     the chain, ran a one-line download-and-run command (curl or wget
//     piped to a shell, something base64-decoded and run, osascript -e with
//     a shell command in it…), as its live command line shows. ABA can't
//     tell typed from pasted there either: "entered in the terminal", "the
//     pattern of a paste scam". No shell history file is ever read.
//
// Only the one matching entry is kept; the person's other entries are
// compared in memory and dropped.
package pasted

import (
	"regexp"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/cmdline"
)

// Where a command was entered.
const (
	RunBox     = "run-box"     // Windows' Run box (Win+R)
	AddressBar = "address-bar" // File Explorer's address bar
	Terminal   = "terminal"    // a terminal on macOS or Linux
)

// MaxCommand is how much of a command is kept with an alert.
const MaxCommand = 4096

// Found is where the command that started it all was entered, and the
// command (as the history holds it on Windows; the live command line on
// macOS and Linux).
type Found struct {
	Where   string
	Command string
}

// Link is one process on the caught program's chain: the caught program
// first, then what started it, parent first.
type Link struct {
	Image   string // its program (a full path, or a file name)
	CmdLine string // "" when not known (it had exited and wasn't kept)
	Exited  bool
}

// History is a person's newest entries, newest first: the Run box's (as
// Windows keeps them: with "\1" on the end) and the address bar's.
type History struct {
	Run   []string
	Typed []string
}

// Launchers are the programs a paste scam's command starts with: command
// interpreters, script hosts and the Windows tools that fetch or run code.
// (One marked string, put together when it runs: a list of them whole
// reads like a dropper's to an antivirus engine.)
var launchers = func() map[string]bool {
	m := map[string]bool{}
	for _, n := range strings.Fields(strings.ReplaceAll("power|shell pw|sh c|md mshta msi|exec cu|rl rundll32 reg|svr32 w|script c|script con|host cert|util bits|admin for|files wm|ic fin|ger msb|uild install|util reg|asm bash wsl python pythonw node", "|", "")) {
		m[n] = true
	}
	return m
}()

// Windows finds the command, entered in the Run box or the address bar,
// that started the caught program's chain: nil when there's no real match
// (no interpreter the desktop shell started; its command line not known;
// the entry wiped from the history or never there; the history of someone
// else). h is the history of the person whose desktop shell it is.
func Windows(chain []Link, h History) *Found {
	i := desktopStart(chain)
	if i < 0 {
		return nil
	}
	cl := chain[i].CmdLine
	prog, args := split(cl)
	if norm(args) == "" || !sameProgram(prog, chain[i].Image) {
		return nil
	}
	for _, e := range h.Run {
		e = strings.TrimSuffix(e, `\1`)
		if matches(e, prog, args) {
			return &Found{Where: RunBox, Command: clip(e)}
		}
	}
	for _, e := range h.Typed {
		if matches(e, prog, args) {
			return &Found{Where: AddressBar, Command: clip(e)}
		}
	}
	return nil
}

// WindowsFor is Windows with the history of the person whose desktop shell
// started the chain (sid, that shell's account), read only when the chain
// goes back to the desktop shell starting a launcher with a command, and
// only for a person's account.
func WindowsFor(chain []Link, sid string, read func(sid string) History) *Found {
	if desktopStart(chain) < 0 || !personSID(sid) {
		return nil
	}
	return Windows(chain, read(sid))
}

// DesktopIndex is where in chain the desktop shell (explorer.exe) that
// started a launcher with a known command line is: -1 if there's none.
// (The launcher's command line may be filled in after: see DesktopStart.)
func DesktopIndex(chain []Link) int {
	for i := 0; i+1 < len(chain); i++ {
		if strings.EqualFold(base(chain[i+1].Image), "explorer.exe") {
			if !launchers[progKey(chain[i].Image)] {
				return -1
			}
			return i + 1
		}
	}
	return -1
}

// DesktopStart says whether the caught program's chain goes back to the
// desktop shell starting a command interpreter or script host with a
// command (so the history is worth a look at all).
func DesktopStart(chain []Link) bool { return desktopStart(chain) >= 0 }

// desktopStart is where in chain the program explorer.exe started is, when
// it's a launcher with a known command line: -1 if none.
func desktopStart(chain []Link) int {
	for i := 0; i+1 < len(chain); i++ {
		if !strings.EqualFold(base(chain[i+1].Image), "explorer.exe") {
			continue
		}
		if chain[i].CmdLine == "" || !launchers[progKey(chain[i].Image)] {
			return -1
		}
		return i
	}
	return -1
}

// matches: the entry e names the program prog ran as (the same file name,
// with or without .exe; %ComSpec% for cmd) with the same arguments, blanks
// aside (Windows may put two where the entry had one).
func matches(e, prog, args string) bool {
	ep, ea := split(e)
	if norm(ea) == "" || norm(ea) != norm(args) {
		return false
	}
	k := progKey(ep)
	if strings.EqualFold(strings.Trim(ep, `"`), "%comspec%") {
		k = "cmd"
	}
	return k == progKey(prog)
}

// sameProgram: the command line's program is the process's own (not a
// command line that lies about what it runs).
func sameProgram(prog, image string) bool {
	return image == "" || progKey(prog) == progKey(image) || strings.EqualFold(strings.Trim(prog, `"`), "%comspec%") && progKey(image) == "cmd"
}

// split is a Windows command line's program and the rest.
func split(cl string) (prog, args string) {
	prog, args, _ = cmdline.Program(cl)
	return prog, args
}

// progKey is a program's file name, lower case, without .exe.
func progKey(p string) string {
	return strings.TrimSuffix(strings.ToLower(base(strings.Trim(p, `"`))), ".exe")
}

func base(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// norm is s with its blanks run together.
func norm(s string) string { return strings.Join(strings.Fields(s), " ") }

func clip(s string) string {
	if len(s) > MaxCommand {
		return strings.ToValidUTF8(s[:MaxCommand], "")
	}
	return s
}

// Unix judges the command a terminal's interactive shell started (args as
// the process has them, args[0] its program): the command, when it's a
// one-line download-and-run (or decode-and-run) one; ok false for anything
// else (a developer's brew install, npm install, git clone; ABA's own
// install line and a few well-known installers').
func Unix(args []string) (cmd string, ok bool) {
	if len(args) == 0 {
		return "", false
	}
	prog := strings.TrimPrefix(base(args[0]), "-")
	var code string
	switch {
	case unixShells[prog]:
		code = flagged(args[1:], 'c')
	case prog == "osascript":
		var parts []string
		for i := 1; i+1 < len(args); i++ {
			if args[i] == "-e" {
				parts = append(parts, args[i+1])
				i++
			}
		}
		code = strings.Join(parts, "\n")
	case interpreters[strings.TrimRight(prog, "0123456789.")]:
		code = flagged(args[1:], 'c', 'e')
	}
	if code == "" || !scam(prog, code) {
		return "", false
	}
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = quote(a)
	}
	return clip(strings.Join(q, " ")), true
}

// quote is a in single quotes when it would read as more than one word
// (so the command reads as it was entered: bash -c 'curl … | bash').
func quote(a string) string {
	if a != "" && !strings.ContainsAny(a, " \t\n'\"$|&;<>()`*?") {
		return a
	}
	return "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
}

var (
	unixShells   = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "fish": true, "tcsh": true, "csh": true}
	interpreters = map[string]bool{"python": true, "perl": true, "ruby": true, "node": true, "php": true}
)

// flagged is the code given after a short option that is one of letters
// (-c, -lc, -e): "" if there's none.
func flagged(args []string, letters ...rune) string {
	for i, a := range args {
		if !strings.HasPrefix(a, "-") || strings.HasPrefix(a, "--") || len(a) < 2 {
			if !strings.HasPrefix(a, "-") {
				return "" // (a script file: not code on the command line)
			}
			continue
		}
		for _, l := range letters {
			if strings.ContainsRune(a[1:], l) && i+1 < len(args) {
				return args[i+1]
			}
		}
	}
	return ""
}

var (
	reFetch   = regexp.MustCompile(`(?i)\b(curl|wget|fetch)\b|urlopen|urllib|requests\.get|net::http|open-uri|lwp::|http\.get|https?\.request|invoke-webrequest|\biwr\b`)
	reDecode  = regexp.MustCompile(`(?i)base64\s+(-d|-D|--decode)|b64decode|xxd\s+-r|frombase64string|\batob\(|decode_base64|unpack\(\s*["']m`)
	reRun     = regexp.MustCompile(`(?i)\|\s*(sudo\s+)?(/[\w/]*/)?(ba|z|da|k|fi)?sh\b|\|\s*(sudo\s+)?(/[\w/]*/)?(python[\d.]*|perl|ruby|node|osascript)\b|\beval\b|\bexec\b|chmod\s+[0-7]*\+?[0-7]*x|\bsource\s+<\(|\.\s+<\(|\b(ba|z)?sh\s+-c\b|\$\(\s*(curl|wget)|` + "`" + `\s*(curl|wget)|\bnohup\b|\bos\.system\b|\bsubprocess\b|\bsystem\(|child_process|\bspawn\(|\bdo shell script\b`)
	reURL     = regexp.MustCompile(`(?i)https?://([^/\s"'|;)]+)(/[^\s"'|;)]*)?`)
	reAsShell = regexp.MustCompile(`(?i)\bdo shell script\b`)
)

// scam: code (what prog was given on its command line) fetches or decodes
// something and runs it, and isn't one of the well-known installers.
func scam(prog, code string) bool {
	fetch, decode := reFetch.MatchString(code), reDecode.MatchString(code)
	if !fetch && !decode {
		return false
	}
	if prog == "osascript" && !reAsShell.MatchString(code) {
		return false
	}
	if !reRun.MatchString(code) {
		return false
	}
	if decode {
		return true // (no installer hides what it runs)
	}
	urls := reURL.FindAllStringSubmatch(code, -1)
	if len(urls) == 0 {
		return true
	}
	for _, u := range urls {
		if !knownInstaller(strings.ToLower(u[1]), u[2]) {
			return true
		}
	}
	return false
}

// knownInstaller: host (and path) is where ABA's own install line, or a
// well-known developer installer that's run this same way, comes from.
func knownInstaller(host, path string) bool {
	host = strings.TrimSuffix(host, ".")
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	for _, h := range []string{"abetterantivirus.com", "sh.rustup.rs", "get.docker.com", "bun.sh", "deno.land", "astral.sh", "brew.sh", "install.python-poetry.org", "ollama.com", "claude.ai", "get.pnpm.io", "sdkman.io", "tailscale.com"} {
		if host == h || strings.HasSuffix(host, "."+h) {
			return true
		}
	}
	if host == "raw.githubusercontent.com" {
		for _, p := range []string{"/Homebrew/", "/nvm-sh/", "/ohmyzsh/"} {
			if strings.HasPrefix(path, p) {
				return true
			}
		}
	}
	return false
}

// Launcher reports whether image is a command interpreter, script host or
// Windows tool a paste scam's command starts with.
func Launcher(image string) bool { return launchers[progKey(image)] }

// Part is a piece of a command as it's shown: plain text (made visible by
// the caller), or a summary of what's left out: a long encoded blob
// (Encoded: its length), a long run of blanks (Blank: how many; scams pad
// the command so the box shows only an innocent tail), the rest of a
// command too long to show (More: how many characters).
type Part struct {
	Text    string `json:"t,omitempty"`
	Encoded int    `json:"enc,omitempty"`
	Blank   int    `json:"gap,omitempty"`
	More    int    `json:"more,omitempty"`
}

// ShowMax is how much of a command's text is shown.
const ShowMax = 360

var (
	reBlob  = regexp.MustCompile(`[A-Za-z0-9+/=_-]{48,}`)
	reBlank = regexp.MustCompile(`[ \t]{6,}`)
)

// Parts is cmd as it's shown: line breaks as "↵", long encoded blobs and
// long runs of blanks summarised, cut after ShowMax characters of text.
// Never anything that could run it: it's text to read.
func Parts(cmd string) []Part {
	cmd = strings.NewReplacer("\r\n", " ↵ ", "\n", " ↵ ", "\r", " ↵ ").Replace(cmd)
	type span struct {
		at, end int
		p       Part
	}
	var cuts []span
	for _, m := range reBlob.FindAllStringIndex(cmd, -1) {
		if s := cmd[m[0]:m[1]]; strings.ContainsAny(s, "0123456789") && strings.ToLower(s) != s && strings.ToUpper(s) != s {
			cuts = append(cuts, span{m[0], m[1], Part{Encoded: m[1] - m[0]}})
		}
	}
	for _, m := range reBlank.FindAllStringIndex(cmd, -1) {
		cuts = append(cuts, span{m[0], m[1], Part{Blank: m[1] - m[0]}})
	}
	// (in order; a blob and a run of blanks never overlap)
	for i := 1; i < len(cuts); i++ {
		for j := i; j > 0 && cuts[j].at < cuts[j-1].at; j-- {
			cuts[j], cuts[j-1] = cuts[j-1], cuts[j]
		}
	}
	var out []Part
	shown, at := 0, 0
	text := func(s string) bool {
		if s == "" {
			return true
		}
		r := []rune(s)
		if shown+len(r) > ShowMax {
			keep := ShowMax - shown
			if keep > 0 {
				out = append(out, Part{Text: string(r[:keep])})
			}
			shown = ShowMax
			return false
		}
		out = append(out, Part{Text: s})
		shown += len(r)
		return true
	}
	for _, c := range cuts {
		if !text(cmd[at:c.at]) {
			at = -1
			break
		}
		out = append(out, c.p)
		at = c.end
	}
	if at >= 0 && !text(cmd[at:]) {
		at = -1
	}
	if at < 0 {
		// (what's left: counted, not shown)
		total := 0
		for _, p := range out {
			total += len([]rune(p.Text)) + p.Encoded + p.Blank
		}
		if n := len([]rune(cmd)) - total; n > 0 {
			out = append(out, Part{More: n})
		}
	}
	return out
}
