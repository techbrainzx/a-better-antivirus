package classify

// Toolbox and Distrobox: a container of the person's own (rootless podman)
// they type commands into as if it were their computer. Its programs sit in
// the person's own folder (~/.local/share/containers), where anything
// running as them can change them, and ABA sees them through the process's
// own view of the files (/proc/<pid>/root/usr/bin/cat): nothing vouches for
// them.
//
// A tool (cat, rsync, cp…: never an app or a script, which outside would be
// judged by where its file is) typed in the container's shell is treated
// like one typed at a terminal outside, and only then, proven the same way
// all along:
//
//	cat (in the container) ← its interactive shell, at the container's terminal
//	  ← conmon (podman's, root's file), which ran it
//	  ← podman exec --interactive --tty <the same container>, which started
//	    that conmon (ABA's record of process starts: conmon leaves it)
//	  ← toolbox enter / distrobox-enter (or podman typed by hand)
//	  ← a shell typed into at a real terminal, the one podman runs on.
//
// Anything else (toolbox run from a script, no terminal, a shell not typed
// into, a chain ABA can't follow) is frozen as before, with words that say
// what it is: a program in your toolbox container.

import (
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// inContainer: /proc/<pid>/root/… is a program seen through a process's own
// view of the files (a container's: procinfo.HereName gives that name when
// the file isn't there on this system).
var inContainer = regexp.MustCompile(`^/proc/\d+/root(/.*)$`)

// containerFile is the file's path inside its container ("" if it isn't one).
func containerFile(image string) string {
	if m := inContainer.FindStringSubmatch(image); m != nil {
		return m[1]
	}
	return ""
}

// PinPath is a program's path for a rule ("It's mine"), the same whichever
// process of its container it was seen through: /proc/*/root/… (pinned by
// its fingerprint: trust.Rule).
func PinPath(image string) string {
	if f := containerFile(image); f != "" {
		return "/proc/*/root" + f
	}
	return image
}

// LiveView is a toolbox program's file (image, seen through pid's view of
// the files) through another process of its container that still runs,
// once pid has exited: its fingerprint for "It's mine" (a typed cat is
// gone before ABA reads it). The chain seen while it ran names them: the
// shell it was typed into, say. "" if image isn't a container's, pid
// still runs, or none of the chain's does.
func LiveView(pid uint32, image string) string {
	inner := containerFile(image)
	if inner == "" || view.Started(pid) != 0 {
		return ""
	}
	traceMu.Lock()
	t, ok := traceCache[pid]
	traceMu.Unlock()
	if !ok || t.image != image || len(t.links) < 2 {
		return ""
	}
	for _, l := range t.links[1:] {
		// (Still that program of the container: a PID that's someone
		// else's now has another file, or the system's view.)
		if l.pid != 0 && containerFile(l.image) != "" && view.Started(l.pid) != 0 && view.Image(l.pid) == l.image {
			return "/proc/" + strconv.FormatUint(uint64(l.pid), 10) + "/root" + inner
		}
	}
	return ""
}

// toolboxOwnNote: the vouch note of a toolbox's program.
const toolboxOwnNote = "it's the container's own program, in your folder: no package on this system owns it"

// Each toolbox tool's fingerprint the first time it's seen typed at the
// container's terminal (config.ToolboxPrint). Its file is in your own
// folder: anything running as you can replace it (podman cp, a write into
// the container's files) and wait for you to type its name. A later read
// by a different file under that name isn't let off as typed: frozen, in
// plain words. It's mine on that alert (a rule pinned to the new file's
// fingerprint) makes the new file the one remembered: after you update the
// container's packages, once per tool.
var toolboxPrints struct {
	sync.Mutex
	m      map[string]config.ToolboxPrint
	loaded bool
	load   func() map[string]config.ToolboxPrint
	save   func(map[string]config.ToolboxPrint) error
}

// SetToolboxPrints hands the classifier where the remembered fingerprints
// are kept (config.LoadToolboxPrints, SaveToolboxPrints): the service
// calls it at start. Without it they're kept until ABA stops.
func SetToolboxPrints(load func() map[string]config.ToolboxPrint, save func(map[string]config.ToolboxPrint) error) {
	toolboxPrints.Lock()
	defer toolboxPrints.Unlock()
	toolboxPrints.load, toolboxPrints.save, toolboxPrints.m, toolboxPrints.loaded = load, save, nil, false
}

// toolboxChanged says why the toolbox tool at image (pid, in container,
// typed at its terminal) isn't the file first seen typed there, "" when it
// is (or is the first, or can't be fingerprinted: then as before).
func (c *Classifier) toolboxChanged(image string, pid uint32, container string) string {
	inner := containerFile(image)
	if inner == "" || c.Hash == nil {
		return ""
	}
	h := c.Hash(image)
	if v := LiveView(pid, image); h == "" && v != "" {
		h = c.Hash(v)
	}
	if h == "" {
		return ""
	}
	key := container + "\x00" + inner
	toolboxPrints.Lock()
	defer toolboxPrints.Unlock()
	if !toolboxPrints.loaded {
		toolboxPrints.loaded = true
		if toolboxPrints.load != nil {
			toolboxPrints.m = toolboxPrints.load()
		}
	}
	if toolboxPrints.m == nil {
		toolboxPrints.m = map[string]config.ToolboxPrint{}
	}
	keep := func() {
		toolboxPrints.m[key] = config.ToolboxPrint{SHA256: strings.ToLower(h), First: time.Now()}
		if toolboxPrints.save != nil {
			_ = toolboxPrints.save(toolboxPrints.m)
		}
	}
	was, ok := toolboxPrints.m[key]
	switch {
	case !ok:
		keep()
		return ""
	case strings.EqualFold(was.SHA256, h):
		return ""
	}
	for _, r := range c.Ignore {
		if r.SHA256 != "" && strings.EqualFold(r.SHA256, h) && r.Path != "" && Glob(r.Path, image) {
			keep() // (you said it's yours: the new one from now on)
			return ""
		}
	}
	name := filepath.Base(inner)
	return name + " in your " + container + " container isn't the file it was when ABA first saw you type it there (" + was.First.Format("Jan 2") + "): anything running as you can replace the container's programs, so this one is judged like any program nobody vouches for. If you updated the container's packages yourself, choose \"It's mine\""
}

// toolboxOf is the toolbox (or distrobox) container the chain runs in and,
// when ok, the proof that the reader was typed into the container's own
// shell by someone at a real terminal (see the top of this file): the
// index of that shell, the shell outside it was typed from, and the
// container's name ("" if unknown). in is true when the reader runs inside
// a container under conmon at all.
type toolboxChain struct {
	in      bool
	typed   bool
	shell   int // the container's interactive shell (links[shell])
	outside *link
	name    string
	tool    string // toolbox, distrobox or podman: how it was entered
}

func toolboxOf(links []link) toolboxChain {
	var tb toolboxChain
	if len(links) == 0 || containerFile(links[0].image) == "" {
		return tb
	}
	// The container's part: the reader, plain tools, its shell.
	i := 0
	for i < len(links) && containerFile(links[i].image) != "" {
		i++
	}
	// conmon ran it (and maybe the copy of conmon that started it, gone).
	if i >= len(links) || !conmon(&links[i]) {
		return tb
	}
	tb.in = true
	if links[i].pid != 0 {
		tb.name = argAfter(view.Args(links[i].pid), "-n")
	}
	shell := i - 1 // what conmon ran: the container's shell, typed into
	if sh := &links[shell]; sh.kind != kindShell || sh.code != codeInput || sh.terminal == "" || tb.name == "" {
		return tb
	}
	for i < len(links) && conmon(&links[i]) {
		i++
	}
	// podman exec, interactive, at a terminal, into the same container.
	if i >= len(links) {
		return tb
	}
	pm := &links[i]
	if pm.pid == 0 || filepath.Base(pm.image) != "podman" || !pm.sig.Valid || pm.tty == 0 {
		return tb
	}
	args := view.Args(pm.pid)
	if !podmanExecIT(args, tb.name) {
		return tb
	}
	tb.tool = "podman"
	i++
	// toolbox enter, or distrobox-enter (a script the package owns).
	if i < len(links) {
		l := &links[i]
		switch {
		case l.pid != 0 && filepath.Base(l.image) == "toolbox" && l.sig.Valid && len(view.Args(l.pid)) > 1 && view.Args(l.pid)[1] == "enter":
			tb.tool = "toolbox"
			i++
		case l.code == codeScript && l.scriptOK && filepath.Base(l.script) == "distrobox-enter":
			tb.tool = "distrobox"
			i++
		}
	}
	// The shell it was typed into, at podman's terminal.
	if i >= len(links) {
		return tb
	}
	out := &links[i]
	if out.kind != kindShell || out.code != codeInput || out.terminal == "" || out.tty != pm.tty || !out.sig.Valid {
		return tb
	}
	tb.typed, tb.shell, tb.outside = true, shell, out
	return tb
}

// conmon: podman's container monitor, root's file the system vouches for.
func conmon(l *link) bool {
	return filepath.Base(l.image) == "conmon" && l.sig.Valid && l.rootOnly && containerFile(l.image) == ""
}

// podmanExecIT: podman's arguments run a command in container with its
// input from the terminal (exec --interactive --tty).
func podmanExecIT(args []string, container string) bool {
	exec, in, tty, named := false, false, false, false
	for _, a := range args {
		switch {
		case a == "exec":
			exec = true
		case a == "--interactive" || a == "--interactive=true" || a == "-i":
			in = true
		case a == "--tty" || a == "--tty=true" || a == "-t":
			tty = true
		case a == "-it" || a == "-ti":
			in, tty = true, true
		case exec && a == container:
			named = true
		}
	}
	return exec && in && tty && named
}

// argAfter is the argument after flag ("" if none).
func argAfter(args []string, flag string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag {
			return args[i+1]
		}
	}
	return ""
}

// label names the container: "fedora-toolbox-45 toolbox" (its kind alone
// when its name is unknown).
func (tb toolboxChain) label() string {
	kind := "toolbox"
	if tb.tool == "distrobox" {
		kind = "distrobox"
	}
	return strings.TrimSpace(tb.name + " " + kind)
}

// where: the program runs inside a toolbox container, so its file is in
// the person's own folder; how to say which.
func (tb toolboxChain) where() string {
	return "your " + tb.label() + " container"
}

// toolboxFrozenWhy is the reason for a program in a toolbox container that
// wasn't proven typed: what it is, and what to do if it's yours.
func toolboxFrozenWhy(by string, l *link, tb toolboxChain) string {
	return by + l.name + " runs inside " + tb.where() + ": its programs sit in your own folder (~/.local/share/containers), so ABA can't tell them from a changed copy, and ABA couldn't see it typed at a terminal. If you ran it yourself, choose \"It's mine\""
}
