//go:build darwin || linux

package classify

// Coding agents on macOS and Linux (see agents.go): found in the chain of
// processes behind a read, once nothing in it made the read critical.
// What tells an agent's program apart is in agents_<os>.go: agentOf (which
// agent a process is), sameMaker (two programs from the same maker),
// systemProgram (the operating system's own), installRoot (where an agent's
// own files are) and npmRoots (where npm puts packages for everyone).

import (
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// agentSpec is a coding agent's program.
type agentSpec struct {
	name string // the agent
	// cli: a program you run in a terminal (or an app runs for you), not
	// an app: it must have been started by you or by an app, not in the
	// background (see startedByPerson).
	cli bool
}

// under reports whether p is inside the folder root ("" never).
func under(p, root string) bool {
	if root == "" || p == "" {
		return false
	}
	root = strings.TrimSuffix(root, "/") + "/"
	return strings.HasPrefix(filepath.Clean(p), root)
}

// agentOrigin is the verdict for a read with a coding agent behind it, once
// nothing in its chain made it critical: the agent itself, or a shell or a
// tool it started (ok false: there's none, or something stands between it
// and the read, and the read is judged as before).
func agentOrigin(links []link) (origin, bool) {
	if !AgentsTrusted() {
		return origin{}, false
	}
	ai := -1
	var spec agentSpec
	for i := range links {
		if s, ok := agentOf(&links[i]); ok {
			ai, spec = i, s
			break
		}
	}
	if ai < 0 {
		return origin{}, false
	}
	ag := &links[ai]
	root := installRoot(ag.image)
	for i := 0; i < ai; i++ {
		if !servesAgent(&links[i], ag, root, "") {
			return origin{}, false
		}
	}
	// None of its processes (the one that read, the app above it) runs code
	// it wasn't shipped with.
	for i := ai; i < len(links); i++ {
		if i > ai && links[i].rec != nil {
			// (A copy of it above that has ended: VS Code's `code` command
			// runs it as Node.js on its own command-line script, which
			// starts the app and quits. How that copy was started can't be
			// read any more, and it runs nothing now: the running app's own
			// start is what's checked. Final test phase: `code` typed in
			// Konsole lost VS Code's coding-agent verdict.)
			continue
		}
		if _, ok := agentOf(&links[i]); ok && foreignCode(&links[i]) != "" {
			return origin{}, false
		}
	}
	if spec.cli && !startedByPerson(links, ai) {
		return origin{}, false
	}
	return origin{tier: config.TierInfo, sweeps: true, noStop: true, agent: spec.name, session: ag.as(),
		reasons: []string{agentNote(links[0].name, spec.name, ag.name, ag.sig.Signer), vouchNote(&links[0])}}, true
}

// servesAgent reports whether l, between a coding agent (ag, its own files
// under root; nil for one installed with npm, whose package is pkgDir) and
// the read, is only the agent's hands: a tool, a shell running a command it
// was given (or one you type into), an interpreter running a script the
// system or a signed app ships, the system's own programs, or the agent's
// own. All with a valid signature (or, on Linux, a package's).
func servesAgent(l *link, ag *link, root, pkgDir string) bool {
	if pkgDir != "" && (under(l.image, pkgDir) || (l.code == codeScript && under(l.script, pkgDir))) {
		return true
	}
	if !l.sig.Valid {
		return false
	}
	ownScript := l.code == codeScript && (l.scriptOK || under(l.script, root))
	switch l.kind {
	case kindTool:
		return true
	case kindShell:
		// (Piped commands were critical already: these come from the agent, a
		// terminal or a vouched script.)
		return l.code == codeGiven || (l.code == codeInput && l.terminal != "") || ownScript
	case kindInterp:
		// A one-liner or a module may load code from the folder it runs in
		// (a project's own json.py, conftest.py): that's not the agent.
		return ownScript
	}
	return systemProgram(l) || (ag != nil && sameMaker(l, ag))
}

// startedByPerson reports whether the command-line agent at links[ai] was
// started by someone (in a terminal they type into), by another agent (an
// editor) or by the system's own apps, not in the background by the system
// (a launch agent, a scheduled job, an orphan the system took over) nor by
// any other app (one of those could be malware with a signature of its own,
// borrowing the agent's trust).
func startedByPerson(links []link, ai int) bool {
	for j := ai + 1; j < len(links); j++ {
		l := &links[j]
		if _, ok := agentOf(l); ok {
			return true
		}
		switch {
		case l.kind == kindShell && l.code == codeInput && l.terminal != "":
			return true
		case l.kind != kindApp:
			continue // a go-between: what started it says
		case managers[l.name]:
			return false
		}
		return systemProgram(l) || (l.sig.Valid && osVendor(l.sig.Signer))
	}
	return false
}

// npmRun is a coding agent installed with npm, run from a terminal: the
// interpreter at links[at] runs its entry script, from its package in
// pkgDir.
type npmRun struct {
	at     int
	pkgDir string
	name   string
	script string
	typed  *link
}

// npmAgentRun finds a coding agent installed with npm behind a read, run
// from a terminal someone types into, with nothing between it and the read
// but its own files and its hands (see servesAgent). nil: there's none.
func npmAgentRun(links []link) *npmRun {
	if !AgentsTrusted() {
		return nil
	}
	for i := range links {
		l := &links[i]
		if l.kind != kindInterp || l.code != codeScript || (l.name != "node" && l.name != "nodejs") {
			continue
		}
		script := l.script
		if view.Resolve != nil {
			script = view.Resolve(script)
		}
		pkgDir, name := npmEntry(script, npmRoots(l), "/", false)
		if pkgDir == "" {
			continue
		}
		typed := typedAbove(links, i)
		if typed == nil || l.tty == 0 {
			return nil
		}
		for j := 0; j < i; j++ {
			o := &links[j]
			if o.image == l.image && o.code == codeScript && under(o.script, pkgDir) {
				continue // the same Node.js running another of its scripts
			}
			if !servesAgent(o, nil, "", pkgDir) {
				return nil
			}
		}
		return &npmRun{at: i, pkgDir: pkgDir, name: name, script: script, typed: typed}
	}
	return nil
}

// covers reports whether links[i] is the npm agent's own (its Node.js, or a
// program or script from its package): not held against the read for
// lacking a signature, which none of it can have.
func (r *npmRun) covers(links []link, i int) bool {
	if r == nil || i > r.at {
		return false
	}
	l := &links[i]
	return i == r.at || under(l.image, r.pkgDir) ||
		(l.image == links[r.at].image && l.code == codeScript && under(l.script, r.pkgDir))
}

func (r *npmRun) origin(links []link) origin {
	return origin{tier: config.TierWarn, sweeps: true, noStop: true, agent: r.name, agentPkg: r.pkgDir, session: links[r.at].as(),
		reasons: []string{npmNote(links[0].name, r.name, r.script, r.typed.name+" on "+r.typed.terminal), vouchNote(&links[0])}}
}

// typedAbove is the shell someone types into that started links[i], through
// tools and shells handed a command; nil if it wasn't started that way.
func typedAbove(links []link, i int) *link {
	for j := i + 1; j < len(links); j++ {
		l := &links[j]
		switch {
		case l.kind == kindShell && l.code == codeInput && l.terminal != "":
			return l
		case l.kind == kindTool || (l.kind == kindShell && l.code == codeGiven):
			continue
		}
		return nil
	}
	return nil
}

// foreignCode says why an agent's process runs code it wasn't shipped with
// (see takeover), "" if it doesn't. An environment that can't be read is
// taken as one that might (as on Windows).
func foreignCode(l *link) string {
	var env []string
	if view.Environ != nil {
		if env = view.Environ(l.pid); env == nil {
			return "how it was started can't be read"
		}
	}
	root := installRoot(l.image)
	cwd := ""
	abs := func(p string) string {
		if filepath.IsAbs(p) {
			return filepath.Clean(p)
		}
		if cwd == "" {
			cwd = view.Cwd(l.pid)
		}
		return filepath.Join(cwd, p)
	}
	return takeover(view.Args(l.pid), env, func(p string) bool { return under(p, root) }, abs)
}

// npmGlobal is where npm puts packages installed for everyone with the
// Node.js at node (<prefix>/bin/node): <prefix>/lib/node_modules/.
func npmGlobal(node string) string {
	bin := filepath.Dir(node)
	if filepath.Base(bin) != "bin" {
		return ""
	}
	return filepath.Join(filepath.Dir(bin), "lib", "node_modules") + "/"
}

// as is l as an ancestor: what a typed command's or a coding agent's bait
// reads are counted by (see Verdict.Session).
func (l *link) as() procinfo.Ancestor {
	return procinfo.Ancestor{PID: l.pid, Image: l.image, CreateTime: view.Started(l.pid)}
}
