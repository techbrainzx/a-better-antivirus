package engine

// A flood that blinds the watch (security review 2026-12-14, U02, round
// 2): on macOS, eslogger reports every file open on the Mac, and a program
// opening ordinary files as fast as it can makes macOS drop events, a bait
// read among them. That is going for ABA's eyes, like stopping Windows'
// Event Log, and it's dealt with the same way (handleBlind): the programs
// behind the flood are named at once, together, grouped by what started
// them (one program can start several to share the work); each group
// nothing vouches for is frozen and its file cut off; one something
// vouches for (an installed build, index or backup tool, a command you
// typed) is only told about. On this alone, never more.

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

const (
	// A group is named when it made floodShareMin of the flood's events or
	// more; at most floodGroups are, the biggest first, until together they
	// made floodCovered of it.
	floodShareMin = 0.10
	floodGroups   = 3
	floodCovered  = 0.70
)

// FloodGroup is one program behind a flood, and its processes that made it.
type FloodGroup struct {
	Starter procinfo.Ancestor
	PIDs    []uint32 // by events made, most first
	Events  int
	Share   float64
}

// FloodProducer is a process behind a flood, as the event source saw it:
// its program file and parent (it may have exited since), and about how
// many events it made.
type FloodProducer struct {
	PID, PPID uint32
	Image     string
	Events    int
}

// FloodBlinders groups the producers of a flood by the program that started
// each process, names the groups behind most of it, and deals with each
// (see the top of this file). It returns the groups, biggest first, for the
// log and Home. A process that has exited is grouped by its program file and
// parent as the event source saw them (a flood of short-lived processes).
func (e *Engine) FloodBlinders(prods []FloodProducer, why string, at time.Time) []FloodGroup {
	e.mu.Lock()
	cls := e.classifier
	e.mu.Unlock()
	if cls == nil || len(prods) == 0 {
		return nil
	}
	total := 0
	for _, p := range prods {
		total += p.Events
	}
	byStarter := map[string]*FloodGroup{}
	events := map[uint32]int{}
	for _, pr := range prods {
		pid := pr.PID
		if pid == 0 || pid == e.SelfPID {
			continue
		}
		img, _ := e.Ops.ImagePath(pid)
		ct := e.Ops.CreateTime(pid)
		alive := img != "" && ct != 0
		if !alive {
			img = pr.Image
		}
		if img == "" || (alive && e.isOwn(pid, ct)) { // (ABA by its process: part E, note vi)
			continue
		}
		self := procinfo.Ancestor{PID: pid, Image: img, CreateTime: ct, Exited: !alive}
		var chain []procinfo.Ancestor
		switch {
		case alive:
			chain = e.ancestors(pid)
		case pr.PPID > 1 && e.Ops.CreateTime(pr.PPID) != 0:
			pimg, _ := e.Ops.ImagePath(pr.PPID)
			chain = append([]procinfo.Ancestor{{PID: pr.PPID, Image: pimg, CreateTime: e.Ops.CreateTime(pr.PPID)}}, e.ancestors(pr.PPID)...)
		}
		chain, _ = reportSure(chain) // (combined build: only what the system confirms; reportSure, the starter-rule step)
		st := e.floodStarter(cls, self, chain)
		k := fmt.Sprintf("%d:%d", st.PID, st.CreateTime)
		if st.Exited || st.PID == 0 {
			k = "file:" + strings.ToLower(st.Image)
		}
		g := byStarter[k]
		if g == nil {
			g = &FloodGroup{Starter: st}
			byStarter[k] = g
		}
		if alive {
			g.PIDs = append(g.PIDs, pid)
		}
		events[pid] = pr.Events
		g.Events += pr.Events
	}
	var groups []*FloodGroup
	for _, g := range byStarter {
		sort.Slice(g.PIDs, func(i, j int) bool { return events[g.PIDs[i]] > events[g.PIDs[j]] })
		g.Share = float64(g.Events) / float64(total)
		groups = append(groups, g)
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].Events > groups[j].Events })
	var out []FloodGroup
	covered := 0.0
	for _, g := range groups {
		if len(out) == floodGroups || covered >= floodCovered || g.Share < floodShareMin {
			break
		}
		out = append(out, *g)
		covered += g.Share
	}
	names := FloodNames(out)
	for _, g := range out {
		// (The process judged: the starter when it's still running, else
		// the busiest one still running, else the program file alone.)
		pid, img := uint32(0), g.Starter.Image
		switch {
		case !g.Starter.Exited && g.Starter.PID != 0:
			pid = g.Starter.PID
		case len(g.PIDs) > 0:
			pid = g.PIDs[0]
			img, _ = e.Ops.ImagePath(pid)
		}
		what := "made so many file events that macOS dropped some (" + why + "), which blinds ABA's watch of the baits"
		if len(out) > 1 {
			what += "; together with " + strings.Join(otherNames(names, FloodNames([]FloodGroup{g})[0]), ", ")
		}
		var also []uint32
		for _, p := range g.PIDs {
			if p != pid {
				also = append(also, p)
			}
		}
		b := &detect.Blind{Kind: "flood", Key: fmt.Sprintf("flood-%s-%d-%d", strings.ToLower(g.Starter.Image), g.Starter.PID, g.Starter.CreateTime),
			Target: "ABA's file watch", What: what, Setting: "ABA's file watch (eslogger)", Also: also,
			How: fmt.Sprintf("it made %d%% of the file events then", int(g.Share*100+0.5))}
		created := int64(0)
		if pid != 0 {
			created = e.Ops.CreateTime(pid)
		}
		e.HandleAccess(&detect.Access{Time: at, Op: detect.OpBlind, PID: pid, Image: img, Created: created, Blind: b})
		for _, p := range g.PIDs {
			e.NoteFlood(p, "it made so many file events that the system dropped some, which hides what else happens in that moment")
		}
	}
	return out
}

func otherNames(all []string, me string) []string {
	var out []string
	for _, n := range all {
		if n != me {
			out = append(out, n)
		}
	}
	return out
}

// FloodNames is each group in a few words: "make (pid 12) with 3 processes".
func FloodNames(groups []FloodGroup) []string {
	var out []string
	for _, g := range groups {
		n := fmt.Sprintf("%s (pid %d)", filepath.Base(g.Starter.Image), g.Starter.PID)
		if g.Starter.Exited || g.Starter.PID == 0 {
			n = filepath.Base(g.Starter.Image) + " (short-lived processes, exited)"
		}
		if len(g.PIDs) > 1 || (len(g.PIDs) == 1 && g.PIDs[0] != g.Starter.PID) {
			n += fmt.Sprintf(" with %d processes", len(g.PIDs))
		}
		out = append(out, n)
	}
	return out
}

// floodStarter is the program behind a process of a flood: up its chain,
// itself first, past the system's own programs, shells and script hosts
// (those do what they're told), the first program of its own, and the
// programs of their own that started that one in turn (one program can
// start several to share the work): the furthest of them, before the chain
// reaches the system, a shell or its end. Itself when there's none.
func (e *Engine) floodStarter(cls *classify.Classifier, self procinfo.Ancestor, chain []procinfo.Ancestor) procinfo.Ancestor {
	plain := func(a procinfo.Ancestor) bool {
		return a.Image != "" && a.PID > 1 && !cls.SystemBinary(a.Image) && !classify.IsShell(a.Image) && !classify.ScriptHost(a.Image) && !e.isOwn(a.PID, a.CreateTime)
	}
	var found *procinfo.Ancestor
	for _, a := range append([]procinfo.Ancestor{self}, chain...) {
		if a.Image == "" || a.PID <= 1 {
			break
		}
		if !plain(a) {
			if found != nil {
				break
			}
			continue
		}
		a := a
		found = &a
	}
	if found == nil {
		return self
	}
	return *found
}

// floodVerdict is handleBlind's verdict for a flood (see the top of this
// file): critical only for a program nothing vouches for, judged as it
// would be reading a bait; told about otherwise (letOffWhy decides).
// proven (round 4): a bait was read unseen during the flood, which the flood
// alone wasn't evidence of: a program let off as typed is critical then.
// typed reports a let-off as typed: only those are kept for FloodReadFound.
func (e *Engine) floodVerdict(cls *classify.Classifier, pid uint32, image string, sig provenance.Result, chain []procinfo.Ancestor, proven string) (v classify.Verdict, st procinfo.Ancestor, typed bool) {
	self := procinfo.Ancestor{PID: pid, Image: image, CreateTime: e.Ops.CreateTime(pid)}
	st = e.floodStarter(cls, self, chain)
	ssig := sig
	if st.PID != pid || st.Image != image {
		ssig = e.ancestorSig(st) // (combined build: the starter's running code, its file once it has exited)
	}
	v = cls.Final(st.Image, st.PID, classify.Bait{}, ssig)
	if proven != "" && !v.ByRule {
		return classify.Verdict{Tier: config.TierCritical, Reasons: append([]string{proven}, v.Reasons...)}, st, false
	}
	why, let := e.letOffWhy(cls, v, st, chain)
	switch let {
	case floodIgnored:
		return v, st, false
	case floodTyped:
		return classify.Verdict{Tier: config.TierWarn, NoStop: true, Reasons: []string{why}}, st, true
	case floodVouched:
		return classify.Verdict{Tier: config.TierWarn, NoStop: true, Reasons: append([]string{why}, v.Reasons...)}, st, false
	}
	return classify.Verdict{Tier: config.TierCritical, Reasons: append([]string{why}, v.Reasons...)}, st, false
}

// How a flood's program is let off (letOffWhy).
type floodLet int

const (
	floodNotLetOff floodLet = iota // critical: nothing vouches for it
	floodIgnored                   // Apple's own, built in, or a rule of yours covers it: not even told
	floodTyped                     // a build or job you typed at a terminal: told, never frozen on the flood alone
	floodVouched                   // signed or installed: told
)

// letOffWhy is THE decision whether a flood's program (st, its verdict v
// as a program reading a bait) is let off, and why: in one place, on
// purpose. Only a let-off as typed is frozen later when a bait read unseen
// turns up in the flood (FloodReadFound); an ignored or vouched one never
// is (round 5: Spotlight's re-index, or a build tool, isn't blamed for a
// read it has nothing to do with).
//
// COMBINE (with fix-security-e): the typed branch below is what the combine
// replaces with that branch's "Was this you?" hold (the command frozen, never
// the terminal or the login shell). Nothing else here changes for it.
func (e *Engine) letOffWhy(cls *classify.Classifier, v classify.Verdict, st procinfo.Ancestor, chain []procinfo.Ancestor) (string, floodLet) {
	if v.Ignored {
		return "", floodIgnored
	}
	// A build you typed is yours, whatever it is: told about, never frozen
	// on this alone. Typed (rounds 4 and 5): the process has a controlling
	// terminal (macOS, Linux), and above it, past whatever the build runs
	// in (make, git, npm), the outermost shell was started by a terminal
	// app, sshd or an editor, itself a genuine program. A shell started by
	// any other program (sh -c, cmd /c, PowerShell run by it) is that
	// program's, not yours.
	// COMBINE with part E: replace this typed let-off with E's "Was this you?" hold (budgetBait, budget.go); keep vouched as told only.
	if e.typedAtTerminal(cls, st, chain) {
		return filepath.Base(st.Image) + " was started from a terminal (a build or job you ran): only told", floodTyped
	}
	if v.Tier == config.TierCritical {
		return "nothing vouches for " + filepath.Base(st.Image), floodNotLetOff
	}
	return filepath.Base(st.Image) + " is a program something vouches for (" + strings.Join(trimReasons(v.Reasons), "; ") +
		"): a big build, index or backup does this too, so it's only told", floodVouched
}

// floodTTY reports whether pid has a controlling terminal (Windows has
// none to ask: always true there, the shell's starter decides).
var floodTTY = hasTTY

// COMBINE with part E: delete with the typed let-off in letOffWhy (E's budgetBait), or keep only to word the alert.
//
// typedAtTerminal: st, the program behind a flood, was started from a
// terminal someone types into (see floodVerdict).
func (e *Engine) typedAtTerminal(cls *classify.Classifier, st procinfo.Ancestor, chain []procinfo.Ancestor) bool {
	if st.PID == 0 || st.Exited || !floodTTY(st.PID) {
		return false
	}
	// (chain is st's own, or a process's of its group below it: start
	// above st.)
	i := 0
	for i < len(chain) && chain[i].PID != st.PID {
		i++
	}
	if i == len(chain) {
		i = -1
	}
	outer := -1
	for j := i + 1; j < len(chain); j++ {
		a := chain[j]
		switch {
		case classify.IsShell(a.Image):
			outer = j
			continue
		case outer >= 0 && strings.EqualFold(filepath.Base(a.Image), "login"):
			continue // (macOS: Terminal → login → zsh)
		case outer < 0:
			// (make, ninja, npm, git and its hooks, xcrun: what a typed
			// build runs in, below the shell, system programs or not; the
			// shell above them, its terminal and its host decide: round 5.)
			continue
		}
		break
	}
	if outer < 0 {
		return false
	}
	for j := outer + 1; j < len(chain) && j <= outer+2; j++ {
		a := chain[j]
		if strings.EqualFold(filepath.Base(a.Image), "login") {
			continue
		}
		// (combined build: the terminal host's running code, not only the file at its name)
		return terminalHost(a.Image) && a.Image != "" && (cls.SystemBinary(a.Image) || e.ancestorSig(a).Valid) && !cls.UserWritable(a.Image)
	}
	return false
}

// floodTerminalHosts: programs a person types into a shell through: terminal
// apps, the SSH server, the shell of an editor, and on Windows the
// desktop (a console you opened from the Start menu).
var floodTerminalHosts = map[string]bool{
	"terminal": true, "iterm2": true, "alacritty": true, "kitty": true, "wezterm-gui": true, "wezterm": true, "warp": true,
	"ghostty": true, "hyper": true, "tabby": true, "gnome-terminal-server": true, "konsole": true, "xterm": true,
	"xfce4-terminal": true, "tilix": true, "terminator": true, "foot": true, "kgx": true, "ptyxis-agent": true,
	"mate-terminal": true, "lxterminal": true, "qterminal": true, "urxvt": true, "st": true, "tmux": true, "screen": true,
	"sshd": true, "sshd-session": true, "code": true, "code helper": true, "code helper (plugin)": true, "cursor": true,
	"cursor helper": true, "cursor helper (plugin)": true, "idea": true, "goland": true, "pycharm": true, "webstorm": true,
	"clion": true, "rider": true, "xcode": true, "zed": true, "sublime_text": true, "emacs": true, "nvim": true,
	"windowsterminal.exe": true, "openconsole.exe": true, "explorer.exe": true, "sshd.exe": true, "code.exe": true,
	"cursor.exe": true, "devenv.exe": true, "idea64.exe": true, "goland64.exe": true, "pycharm64.exe": true,
	"rider64.exe": true, "webstorm64.exe": true, "clion64.exe": true,
}

func terminalHost(image string) bool {
	if image == "" {
		return false
	}
	return floodTerminalHosts[strings.ToLower(filepath.Base(image))]
}

func trimReasons(r []string) []string {
	if len(r) > 2 {
		return r[:2]
	}
	return r
}

// letOff is a flood's program that was let off as typed (letOffWhy),
// kept for FloodReadFound.
type letOff struct {
	oa detect.Access
	at time.Time
}

// letOffFor: how long a let-off flood is kept.
const letOffFor = time.Hour

// COMBINE with part E: re-scope letOffFlood and FloodReadFound to E's hold (budgetBait) once the typed let-off is gone.
func (e *Engine) letOffFlood(oa *detect.Access) {
	if oa.Blind == nil || oa.PID == 0 {
		return
	}
	cp := *oa
	b := *oa.Blind
	cp.Blind = &b
	now := time.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.floodLetOff == nil {
		e.floodLetOff = map[string]letOff{}
	}
	for k, l := range e.floodLetOff {
		if now.Sub(l.at) > letOffFor {
			delete(e.floodLetOff, k)
		}
	}
	e.floodLetOff[b.Key] = letOff{oa: cp, at: now}
}

// FloodReadFound: the backup check found bait (a path) read unseen while
// the watch was partly blind since since. Each flood's program let off as
// typed since then is dealt with again, now as critical (frozen, with its
// other processes): the read is the evidence the flood alone wasn't
// (security review 2026-12-14, U02 round 4, N3). It's the flood's program
// that is frozen: the program that read the bait wasn't seen. (The caller
// leaves out a bait ABA itself wrote lately: an indexer's or a sync
// tool's read of it is expected.)
func (e *Engine) FloodReadFound(bait string, since time.Time) {
	e.mu.Lock()
	var todo []letOff
	for k, l := range e.floodLetOff {
		if !l.at.Before(since.Add(-time.Minute)) {
			todo = append(todo, l)
			delete(e.floodLetOff, k)
		}
	}
	e.mu.Unlock()
	for _, l := range todo {
		oa := l.oa
		b := *oa.Blind
		b.Key += "-read"
		b.Proven = "a bait (" + filepath.Base(bait) + ") was read while this program flooded ABA's watch: the program that read it wasn't seen, so ABA froze the one that caused the flood, which hid that read"
		oa.Blind = &b
		e.HandleAccess(&oa)
	}
}
