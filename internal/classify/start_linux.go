package classify

// Trusting one exact command, on Linux.
//
// A shell, interpreter or file tool is never trusted as itself: what it does
// is what it's told. So a rule for one is pinned to its exact command line
// (trust.Rule), and a scheduled backup (tar or rsync of your home folder,
// started by cron or a systemd timer) may be trusted that way with every bait.
//
// The same words can still be made to do something else, and sameStart
// refuses those:
//
//   - started by something nobody vouches for: a stealer's own script running
//     your backup command word for word. Only a chain that is clean all the way
//     up (programs packages own, scripts only root can have written, a
//     terminal someone types into) counts. The command itself may run a script
//     of yours: that script is what you trusted.
//   - with settings in its environment that change what the program does
//     (TAR_OPTIONS adds options to tar, RSYNC_RSH chooses the program rsync
//     sends through, LD_PRELOAD loads code into anything).
//   - in another folder, for a rule that names one: `tar czf b.tgz .` packs
//     whatever folder it's run in.
//   - with a library in it that nobody vouches for.

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"golang.org/x/sys/unix"
)

// envHome is HOME in env ("" none).
func envHome(env []string) string {
	for _, kv := range env {
		if h, ok := strings.CutPrefix(kv, "HOME="); ok {
			return h
		}
	}
	return ""
}

// SweepTrustable reports whether a reader that went through several apps'
// data may be trusted permanently by its exact command line, in the folder
// it ran in: a shell, an interpreter or a tool (a scheduled backup). An
// ordinary program is trusted by its file instead (see trust.Rule).
func SweepTrustable(image string) bool { return ScriptHost(image) }

// behaviourEnv are environment variables that change what a trusted command
// does without changing its words (prefixes end in _).
var behaviourEnv = []string{
	"LD_", "TAR_OPTIONS", "RSYNC_", "GZIP", "XZ_OPT", "XZ_DEFAULTS", "BZIP", "BZIP2", "ZIPOPT", "ZSTD_",
	"BASH_ENV", "ENV", "SHELLOPTS", "BASHOPTS", "PROMPT_COMMAND", "PYTHON", "PERL5", "PERLLIB", "NODE_OPTIONS", "NODE_PATH", "RUBYOPT", "RUBYLIB",
	"GIT_SSH", "GIT_CONFIG", "GIT_EXEC_PATH", "SSH_ASKPASS", "CURL_HOME", "WGETRC", "SED_", "AWKPATH", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS",
}

// changesBehaviour: contained, the program runs in a toolbox container,
// whose folders are all in your own (toolbox_linux.go): its PATH says
// nothing more.
func changesBehaviour(env []string, contained bool, pins []config.PathPin) string {
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if name == "PATH" && contained {
			continue
		}
		if name == "PATH" {
			_, val, _ := strings.Cut(kv, "=")
			if why, _ := pathShadows(val, pins); why != "" {
				return why
			}
			continue
		}
		if helperEnv[name] {
			// (Names the program ssh or git runs to ask for a password or
			// to connect: the system's own, a file only root can have put
			// there, as Fedora's KDE sets SSH_ASKPASS=/usr/bin/ksshaskpass
			// in every session, is no change. Final test phase, Fedora.)
			if _, val, _ := strings.Cut(kv, "="); val == "" || systemHelper(val) {
				continue
			}
			return name
		}
		for _, b := range behaviourEnv {
			if name == b || (strings.HasSuffix(b, "_") && strings.HasPrefix(name, b)) || (b == "PYTHON" && strings.HasPrefix(name, "PYTHON")) {
				return name
			}
		}
	}
	return ""
}

// helperEnv are the variables in behaviourEnv that name one program (a
// password prompt, a connection command) rather than options or code.
var helperEnv = map[string]bool{"SSH_ASKPASS": true, "GIT_SSH": true}

// systemHelper: p is a full path to a program only root can have put
// there (as the system's packages install it), followed through links.
func systemHelper(p string) bool {
	if !strings.HasPrefix(p, "/") || view.RootOnly == nil {
		return false
	}
	if view.Resolve != nil {
		p = view.Resolve(p)
	}
	return view.RootOnly(p)
}

// pathShadows says why a PATH changes what a trusted command runs ("" when
// it doesn't). A program the command runs by name (tar runs gzip that way)
// is the first one PATH finds: what matters is whether a folder others than
// root can write to puts a program of its own before the system's program
// of that name. A folder of yours that only adds programs of its own (pipx
// and pip --user put tools in ~/.local/bin, which Fedora, Ubuntu, Debian,
// Arch and openSUSE all put on PATH) changes nothing the command ran when
// you trusted it; nor one that isn't there.
//
// pins are the programs the person's answer kept (config.IgnoreRule.
// PathPins): one of them, unchanged, is what they said was theirs. miss is
// the one that refused, when it is such a program ("" for any other why).
func pathShadows(val string, pins []config.PathPin) (why, miss string) {
	var shadow string
	why = eachShadow(val, func(mine, system string) bool {
		if pinned(pins, mine) {
			return true
		}
		shadow = mine
		return false
	})
	if shadow != "" {
		return why, shadow
	}
	return why, ""
}

// pinned: the program at p is one of pins, as it was then.
func pinned(pins []config.PathPin, p string) bool {
	for _, x := range pins {
		if x.Path == p {
			st, ok := stampOf(p)
			return ok && st == x
		}
	}
	return false
}

// stampOf is the program at p as a config.PathPin. A link is pinned as
// itself (pointed elsewhere is a change) and as the file it leads to, every
// link in the chain followed (that file overwritten in place is a change
// too: Homebrew, nvm, uv and conda put links on PATH). A link that leads
// nowhere, or round in a loop, has no stamp: refused.
func stampOf(p string) (config.PathPin, bool) {
	if view.Stamp != nil {
		return view.Stamp(p)
	}
	var st unix.Stat_t
	if unix.Lstat(p, &st) != nil {
		return config.PathPin{}, false
	}
	pin := config.PathPin{Path: p, ID: fileID(&st), Size: st.Size, Changed: st.Ctim.Nano()}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		var to unix.Stat_t
		if unix.Stat(p, &to) != nil {
			return config.PathPin{}, false
		}
		pin.Target = fileID(&to) + ":" + strconv.FormatInt(to.Size, 10) + ":" + strconv.FormatInt(to.Ctim.Nano(), 10)
	}
	return pin, true
}

// fileID is a file's device and inode, as "dev:ino".
func fileID(st *unix.Stat_t) string {
	return strconv.FormatUint(uint64(st.Dev), 10) + ":" + strconv.FormatUint(st.Ino, 10)
}

// maxPathPins is the most programs an answer keeps (a pyenv shims folder can
// hold hundreds). Past it the rest aren't kept, so each of those refuses as
// with no answer: never the other way.
const maxPathPins = 512

// PathShadowPins are the programs folders not only root can write to put
// before system programs of the same name on the PATH of pid (running, or
// seen while it was held in its open), as they are now: what "It's mine"
// keeps (alerts.Process.PathShadows). nil when there are none, or its
// environment isn't known.
func PathShadowPins(pid uint32) []config.PathPin {
	_, env, _, _, ok := startOf(pid)
	if !ok {
		return nil
	}
	var out []config.PathPin
	for _, kv := range env {
		val, isPath := strings.CutPrefix(kv, "PATH=")
		if !isPath {
			continue
		}
		eachShadow(val, func(mine, _ string) bool {
			if st, ok := stampOf(mine); ok && len(out) < maxPathPins {
				out = append(out, st)
			}
			return true
		})
	}
	return out
}

// eachShadow walks PATH val as pathShadows does, calling shadow for each
// program a folder not only root can write to puts before a system
// program of the same name (false: refuse it, with that why).
func eachShadow(val string, shadow func(mine, system string) bool) string {
	dirs := strings.Split(val, ":")
	ro := map[string]bool{}
	rootOnly := func(d string) bool {
		v, ok := ro[d]
		if !ok {
			v = view.RootOnly(d)
			ro[d] = v
		}
		return v
	}
	for i, d := range dirs {
		if d == "" || !strings.HasPrefix(d, "/") || view.RootOnly == nil {
			return "PATH with a folder that isn't a full path (" + d + ")"
		}
		if rootOnly(d) {
			continue
		}
		names, err := listDir(d)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue // (nothing in it to run)
			}
			return "PATH with " + d + ", which not only root can write to, and ABA couldn't see what's in it"
		}
		if len(names) > maxPathNames {
			return "PATH with " + d + ", which not only root can write to, and has too many programs to look at"
		}
		for _, n := range names {
			mine := filepath.Join(d, n)
			for _, later := range dirs[i+1:] {
				if later == "" || !strings.HasPrefix(later, "/") || !rootOnly(later) || !fileAt(filepath.Join(later, n)) {
					continue
				}
				if systemHelper(mine) || shadow(mine, filepath.Join(later, n)) {
					break // (a link to a system program, or one the answer kept: the same thing runs)
				}
				return "PATH puts " + mine + ", which not only root can write to, before the system's " + filepath.Join(later, n)
			}
		}
	}
	return ""
}

// maxPathNames is the most programs one PATH folder may hold for ABA to
// look through them all, at a trusted command's every bait read.
const maxPathNames = 4096

func listDir(d string) ([]string, error) {
	if view.List != nil {
		return view.List(d)
	}
	es, err := os.ReadDir(d)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(es))
	for _, e := range es {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	return names, nil
}

func fileAt(p string) bool {
	if view.Exists != nil {
		return view.Exists(p)
	}
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

// fixedArgsReader: l, the reader itself, is a packaged tool that can't
// change the command line it shows (it runs no code but its own; see
// FixedArgs), and nothing else's code is loaded into it.
func fixedArgsReader(l link) bool {
	return l.kind == kindTool && l.code == codeNone && l.rootOnly && l.foreign == "" && FixedArgs(l.image)
}

// pinnedScriptRun: l, the reader, is a packaged shell or interpreter (no
// one else's code loaded) running a script file, the one rule r pins by
// its content (Script, ScriptSHA256: that content is checked in
// ruleCovers, scriptSame).
func pinnedScriptRun(r config.IgnoreRule, l link) bool {
	if r.Script == "" || r.ScriptSHA256 == "" || l.code != codeScript || l.script == "" || !l.rootOnly || l.foreign != "" {
		return false
	}
	if paths.Same(l.script, r.Script) {
		return true
	}
	if view.Resolve != nil {
		return paths.Same(view.Resolve(l.script), r.Script)
	}
	if p, err := filepath.EvalSymlinks(l.script); err == nil {
		return paths.Same(p, r.Script)
	}
	return false
}

// StartLog, when set, is told why a command that matches a rule's words
// wasn't taken as the trusted one (the service log: "why was my backup
// frozen?").
var StartLog func(format string, args ...any)

// sameStart reports whether pid was started the way a rule pinned to a
// command line means (see the top of this file).
func (c *Classifier) sameStart(r config.IgnoreRule, pid uint32) bool {
	why := startDiffers(r, pid)
	if why != "" && StartLog != nil {
		StartLog("pid %d runs the command of a trust rule (%s), but not the trusted way: %s", pid, r.Note, why)
	}
	return why == ""
}

func startDiffers(r config.IgnoreRule, pid uint32) string {
	clearShadowMiss(pid) // (only this look's: noteShadowMiss below)
	if pid == 0 {
		return "no process"
	}
	cwd, env, links, how, ok := startOf(pid)
	if !ok || len(links) == 0 {
		return "it has exited, and wasn't seen while it ran"
	}
	noArgs := how == noStartArgs || how == noStartArgsWhole
	if how != "" && !(noArgs && fixedArgsReader(links[0])) && !(how == noStartArgsWhole && pinnedScriptRun(r, links[0])) {
		// (No record of its command line, for a packaged reader that runs
		// no code of anyone's: the one it shows is the one it started
		// with. An interpreter or a shell can rewrite its own: asked
		// again, unless it runs the very script the rule pins by its
		// content and its command line still fills the space it started
		// with. Final test phase, Fedora: a pyenv shim's burst of starts
		// put the record behind at python's own start, every run.)
		return how
	}
	if r.Dir != "" && cwd != r.Dir {
		return "it runs in " + cwd + ", not " + r.Dir
	}
	if env == nil && view.Environ != nil {
		return "its environment can't be read"
	}
	tb := toolboxOf(links)
	if name := changesBehaviour(env, tb.typed, r.PathPins); name != "" {
		if !tb.typed {
			for _, kv := range env {
				if val, ok := strings.CutPrefix(kv, "PATH="); ok {
					if _, miss := pathShadows(val, r.PathPins); miss != "" {
						noteShadowMiss(pid, miss, envHome(env))
					}
				}
			}
		}
		return "its environment sets " + name
	}
	if links[0].foreign != "" {
		return "it runs code from " + links[0].foreign
	}
	for i := 1; i < len(links); i++ {
		l := &links[i]
		if r.Starter != "" && l.foreign == "" && (l.script != "" && paths.Same(l.script, r.Starter) || paths.Same(l.image, r.Starter)) {
			// The backup's own script (or program) you said was yours:
			// ruleCovers checked it's that very file.
			continue
		}
		if tb.typed && i <= tb.shell && containerFile(l.image) != "" && l.foreign == "" &&
			(l.kind == kindTool || l.kind == kindShell && l.code != codeScript) {
			continue // typed into a toolbox container's own shell (the judge's proof)
		}
		switch {
		case !l.rootOnly:
			return "it was started by " + l.image + ", which nobody vouches for"
		case l.foreign != "":
			return "it was started by " + l.name + ", which runs code from " + l.foreign
		case l.code == codeScript && !l.scriptRO:
			return "it was started by " + l.script + ", a script nobody vouches for"
		case l.code == codeInput && l.terminal == "" && l.unheld == "":
			return "it was started by " + l.name + " running commands piped into it"
		}
	}
	return ""
}

// startOf is how pid was started: looked at now while it runs, or as it was
// seen while it was held in its open (Remember), for a reader that has
// exited by the time its read is judged in full.
func startOf(pid uint32) (cwd string, env []string, links []link, how string, ok bool) {
	if image := view.Image(pid); image != "" && view.Started(pid) != 0 {
		if view.Environ != nil {
			env = view.Environ(pid)
		}
		cwd, how = startedHow(pid)
		return cwd, env, chain(pid, image), how, true
	}
	traceMu.Lock()
	t, hit := traceCache[pid]
	traceMu.Unlock()
	if hit && t.links != nil && t.started != 0 && time.Since(t.at) < 2*time.Minute {
		return t.cwd, t.env, t.links, t.start, true
	}
	return "", nil, nil, "", false
}
