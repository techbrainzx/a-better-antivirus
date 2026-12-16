//go:build linux || darwin

package classify

import (
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// HostedScript is the script file behind process pid, which runs image:
// the file whose code is really at work when the program itself is only a
// launcher the system ships (alerts.Hosted, as rundll32's DLL on Windows).
// "" when there's none to name. From the command lines alone: nothing is
// opened here.
//
//   - A shell or an interpreter running a script (bash x.sh, python3 x.py,
//     osascript x.scpt, node x.js): the script.
//   - A clipboard watcher that runs a command for each copy (wl-paste
//     --watch CMD…): the script CMD runs, or CMD itself when it's a file.
//   - A clipboard tool a script runs (clipnotify in a `while clipnotify`
//     loop, xclip, xsel, wl-copy, wl-paste, pbcopy, pbpaste): the script of
//     the shell or interpreter that started it.
func HostedScript(pid uint32, image string) string {
	// (By the command line and folder it was started with, where ABA's
	// record has them: a process can rewrite its own. Without them, a
	// script only root can have written isn't named: that would vouch for
	// it on the process's own word.)
	args, cwd, sure := startedArgs(pid)
	name := toolName(filepath.Base(image))
	s := scriptOf(name, args, cwd, 0)
	if s == "" && clipTools[name] {
		if pp := view.Parent(pid); pp != 0 && pp != pid {
			if pimg := view.Image(pp); pimg != "" {
				pname := toolName(filepath.Base(pimg))
				if k := kinds[pname]; k == kindShell || k == kindInterp {
					pargs, pcwd, psure := startedArgs(pp)
					s, sure = scriptOf(pname, pargs, pcwd, 0), psure
				}
			}
		}
	}
	if s != "" && !sure && view.RootOnly != nil && view.RootOnly(s) {
		return ""
	}
	return hereName(pid, s)
}

// clipTools are the small clipboard programs a clipper script drives: what
// they do is the script's doing.
var clipTools = set("clipnotify", "xclip", "xsel", "wl-copy", "wl-paste", "pbcopy", "pbpaste")

// scriptBehind is HostedScript on what's known of the process (parent:
// the program, arguments and folder of what started it).
func scriptBehind(image string, args []string, cwd string, parent func() (string, []string, string)) string {
	name := toolName(filepath.Base(image))
	if s := scriptOf(name, args, cwd, 0); s != "" {
		return s
	}
	if clipTools[name] && parent != nil {
		if pimg, pargs, pcwd := parent(); pimg != "" {
			pname := toolName(filepath.Base(pimg))
			if k := kinds[pname]; k == kindShell || k == kindInterp {
				return scriptOf(pname, pargs, pcwd, 0)
			}
		}
	}
	return ""
}

// scriptOf is the script file name (a shell, an interpreter or a watcher)
// runs when started with args in cwd; "" none.
func scriptOf(name string, args []string, cwd string, depth int) string {
	if len(args) == 0 || depth > 3 {
		return ""
	}
	var operand string
	switch kinds[name] {
	case kindShell:
		op, code, _ := shellCode(args)
		if code != codeScript {
			return ""
		}
		operand = op
	case kindInterp:
		op, code := interpCode(name, args, cwd)
		if code != codeScript {
			return ""
		}
		operand = op
	default:
		if name != "wl-paste" {
			return ""
		}
		cmd := watchCommand(args)
		if len(cmd) == 0 {
			return ""
		}
		// wl-paste runs it itself (execvp): a shell or interpreter with its
		// script, or a program file named by its path. A bare name is one
		// from the system's PATH.
		cname := toolName(filepath.Base(cmd[0]))
		if k := kinds[cname]; k == kindShell || k == kindInterp {
			return scriptOf(cname, cmd, cwd, depth+1)
		}
		if !strings.Contains(cmd[0], "/") {
			return ""
		}
		operand = cmd[0]
	}
	// (blank: a script that wrote its own name over its arguments, perl's $0 on a Mac
	// pads it with spaces; no file is named: desktop-round-8)
	if strings.TrimSpace(operand) == "" || operand == "-" {
		return ""
	}
	if strings.HasPrefix(operand, "~/") {
		return "" // (a shell would have expanded it: not a path anything ran)
	}
	if !filepath.IsAbs(operand) {
		if cwd == "" {
			return ""
		}
		operand = filepath.Join(cwd, operand)
	}
	return filepath.Clean(operand)
}

// watchCommand is the command wl-paste --watch (-w) runs for each copy: the
// arguments after the option. nil when it isn't watching.
func watchCommand(args []string) []string {
	for i := 1; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--watch" || a == "-w":
			return args[i+1:]
		case a == "--":
			return nil
		case strings.HasPrefix(a, "--"):
			if a == "--type" || a == "--seat" {
				i++ // (their value is the next argument)
			}
		case len(a) > 1 && a[0] == '-':
			// A cluster of short options (-nw): -w takes the rest; -t and -s
			// take a value.
			for j, ch := range a[1:] {
				if ch == 'w' {
					if j == len(a)-2 {
						return args[i+1:]
					}
					return nil
				}
				if ch == 't' || ch == 's' {
					if j == len(a)-2 {
						i++
					}
					break
				}
			}
		}
	}
	return nil
}

// ScriptBehindTool is the script behind a tool that opened a bait: cat, cp,
// tar, curl, sqlite3, base64… (a kindTool program) that a shell or an
// interpreter running a script started (bash ~/Downloads/grab.sh ran cat),
// straight or through go-betweens that only pass a command on (sh -c "…",
// xargs, env, nohup, sudo, find -exec). by is the program running that
// script. What the tool reads, the script gets: it's the culprit, and what
// the alert names (alerts.Hosted.By).
//
// "" when there's none:
//   - a tool typed into a terminal: the shell reads what you type and runs
//     no script, so neither the shell, its rc file nor the terminal is named
//     (the same line trace draws for a typed command);
//   - a tool an ordinary program or an interpreter given code started;
//   - a script a package owns (the system's own, never the culprit here).
//
// From what was seen of the chain while the bait was opened (Remember): a
// tool like cat has exited by the time the alert is made.
func ScriptBehindTool(pid uint32, image string, gone bool) (script string, by procinfo.Ancestor) {
	// Only the script the verdict itself blames (trace's culprit): a coding
	// agent's own files or a command typed at a terminal never are.
	// (gone: the tool had exited, its number perhaps someone else's: see
	// traceSeen.)
	o, links := traceSeen(image, pid, gone, "", nil)
	l := toolScript(links)
	if l == nil || o.culprit.PID != l.pid || o.culprit.Image != l.image {
		return "", procinfo.Ancestor{}
	}
	return l.script, o.culprit
}

// toolGoBetweens is how far up from the tool the script's program may be.
const toolGoBetweens = 4

// toolScript is the link running the script behind the tool links[0]
// (see ScriptBehindTool); nil none. Everything on the way is a program
// the system vouches for: the script is the one thing nobody does.
func toolScript(links []link) *link {
	if len(links) < 2 {
		return nil // (nothing seen of it: a quick mv over a bait, gone unnamed)
	}
	me := &links[0]
	if !vouched(me) || !(me.kind == kindTool && me.code == codeNone || me.kind == kindShell && me.code == codeGiven) {
		return nil // (sh -c "… < passwords.txt" opens it itself)
	}
	for i := 1; i < len(links) && i <= toolGoBetweens; i++ {
		l := &links[i]
		if !vouched(l) {
			return nil // (that program is what's to blame, not a script)
		}
		switch {
		case l.code == codeScript && l.script != "" && !l.rc:
			if l.scriptRO {
				return nil // (a script only root can have put there)
			}
			return l
		case l.kind == kindTool && l.code == codeNone:
			// xargs, env, nohup, sudo, find -exec: they start what
			// they're told to.
		case l.kind == kindShell && l.code == codeGiven:
			// sh -c "cat …": the command came from whoever started it.
		default:
			// Typed into a terminal, an rc file, an ordinary program, an
			// interpreter given code or reading its input: no script.
			return nil
		}
	}
	return nil
}

// RunsOf is what a shell or an interpreter (image, process pid) runs,
// worked out from args, the command it was started with as ABA's record
// of process starts has it (never re-read here: a program can rewrite its
// own): kind "script" and the file (relative to cwd when it's written so),
// "command" for code written into args (sh -c, osascript -e, python -m)
// or piped into it (curl … | sh: its input isn't a terminal), "" for
// nothing of its own (one you type into, or not a shell or interpreter).
func RunsOf(pid uint32, image string, args []string, cwd string) (kind, what string) {
	name := toolName(filepath.Base(image))
	if cwd == "" && pid != 0 && (kinds[name] == kindShell || kinds[name] == kindInterp) {
		cwd = view.Cwd(pid)
	}
	var operand string
	var code int
	switch kinds[name] {
	case kindShell:
		operand, code, _ = shellCode(args)
	case kindInterp:
		operand, code = interpCode(name, args, cwd)
	default:
		return "", ""
	}
	switch code {
	case codeScript:
		if strings.TrimSpace(operand) == "" || operand == "-" {
			return "command", ""
		}
		if !filepath.IsAbs(operand) && cwd != "" && !strings.HasPrefix(operand, "~/") {
			operand = filepath.Join(cwd, operand)
		}
		return "script", filepath.Clean(operand)
	case codeGiven:
		return "command", writtenCode(args)
	case codeHidden:
		return "command", ""
	case codeInput:
		if in := view.Stdin(pid); in == "" || strings.HasPrefix(in, "/dev/tty") || strings.HasPrefix(in, "/dev/pts/") {
			return "", "" // (a terminal: what you type; or nothing known)
		}
		return "command", ""
	}
	return "", ""
}

// writtenCode is the code written after -c or -e in args, shortened ("" if
// it can't be told).
func writtenCode(args []string) string {
	for i := 1; i+1 < len(args); i++ {
		a := args[i]
		if a == "-c" || a == "-e" || a == "--eval" || (len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.HasSuffix(a, "c")) {
			c := strings.Join(strings.Fields(args[i+1]), " ")
			if r := []rune(c); len(r) > 120 {
				c = string(r[:119]) + "…"
			}
			return c
		}
	}
	return ""
}
