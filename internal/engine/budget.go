package engine

// One look, then the same rules for everyone (docs/typed-and-budget.md).
//
// Whether a person typed a command can't be known from a program running as
// that person: a prompt hook, an alias, a renamed tmux or a terminal
// automation all look like typing. So the verdict no longer leans on it.
// Mildness (typed at a terminal, signed, a coding agent, an everyday
// program) buys one thing only: the first look at one bait or one real
// store, which is told as a warning instead of being frozen. Past that,
// everything is judged alike.
//
// The budget: the distinct baits and real stores each lineage reads in a
// day (budgetDay). The first is the look; the second is held: the command
// that read it (and what it started) is frozen, never the terminal app or
// your login shell, and the alert asks "Was this you?". Its one-click
// answer, Let it run (answered.go), lets the command finish and allows that
// lineage for the rest of the day. Nothing resets the count but the day:
// reads spaced 61 s, 2 or 5 minutes apart, one app per terminal tab, or one
// per helper process all add up.
//
// A lineage (lineageOf):
//   - every command run from your terminals, all tabs and windows together,
//     per user (a hook in each new tab is still the same person's
//     terminals);
//   - a coding agent, with everything it runs;
//   - otherwise a program: its signer and product folder, version folders
//     taken out (Discord's app-1.0.9 and app-1.0.10 are one), never a
//     signer alone (that would pool every Microsoft program). A system tool
//     or script host doing the reading (cmd, esentutl, powershell, python)
//     counts under the program that started it.
//
// A unit (budgetUnit): one bait (sweepUnit: all your plain bait
// files are one), or one real app (a browser's passwords and cookies are
// one), with a wallet add-on in a browser a unit of its own.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// The numbers, in one place.
const (
	// budgetLooks is how many distinct units a lineage reads before the
	// next is held: one. A person looks at one secret now and then; going
	// through a second app's, or a second bait, is what a stealer does, and
	// one click lets a person's own job finish.
	budgetLooks = 1
	// budgetDevKinds: the developer key kind a lineage may not read in a
	// day without being held: the third. Developer keys of every kind
	// count as one unit against the other stores (a deploy tool reads SSH
	// and cloud keys together as its work), but going through a third kind
	// in a day (SSH, AWS, the cluster login, the registry token…) is what
	// a stolen package's install script does (re-check 2). Their owners'
	// reads aren't counted at all (devowner.go).
	budgetDevKinds = 3
	// budgetDay is how long a lineage's reads count: a day. A stealer can
	// wait minutes between reads, rarely a day; spacing reads out must not
	// reset anything.
	budgetDay = 24 * time.Hour
	// budgetWeek and budgetWeekUnits: a lineage's distinct units in a week
	// that are held however far apart they come: the third (one a day for
	// three days is still going through your stores, re-check 2).
	budgetWeek      = 7 * 24 * time.Hour
	budgetWeekUnits = 3
	// budgetMost bounds the lineages remembered (the oldest go first).
	budgetMost = 4096
)

// Tools by what they do with what they read (budgetTool): base names, lower
// case, without .exe.
var (
	// budgetViewers only show a file to the person: the one look is theirs.
	// A viewer must be where the system or a signed app keeps it
	// (budgetTool): a program from Downloads named cat is no viewer.
	budgetViewers = set("cat", "less", "more", "most", "head", "tail", "bat", "batcat", "view", "vi", "vim", "nvim", "gvim", "mvim",
		"nano", "pico", "emacs", "emacsclient", "micro", "joe", "ed", "mcedit", "grep", "egrep", "fgrep", "rg", "ag", "sed", "awk",
		"kate", "gedit", "gnome-text-editor", "mousepad", "xed", "pluma", "featherpad", "kwrite",
		"textedit", "notepad", "notepad++", "wordpad", "code", "code - insiders", "code helper", "code helper (plugin)", "cursor",
		"cursor helper", "cursor helper (plugin)", "windsurf", "zed", "sublime_text", "subl", "bbedit", "textmate", "xxd", "hexdump", "od")
	// budgetSenders send what they read to another computer.
	budgetSenders = set("ssh", "scp", "sftp", "nc", "ncat", "netcat", "socat", "curl", "wget", "ftp", "tftp", "telnet", "rclone",
		"plink", "pscp", "psftp", "smbclient", "bitsadmin", "certutil", "azcopy", "s3cmd", "croc", "magic-wormhole")
	// (Not the cloud CLIs, aws, az, gcloud, gsutil: they read their own keys
	// as their work, the guard's owner rule; on another app's store they
	// aren't viewers, and act at the first read anyway.)
	// budgetArchivers pack what they read into one file.
	budgetArchivers = set("tar", "bsdtar", "gtar", "zip", "7z", "7za", "7zz", "rar", "winrar", "gzip", "pigz", "bzip2", "xz", "zstd",
		"lzma", "ditto", "cpio", "pax", "makecab", "compact", "jar")
	// budgetCopiers copy or sync what they read elsewhere.
	budgetCopiers = set("cp", "rsync", "openrsync", "robocopy", "xcopy", "mv", "dd", "install", "esentutl", "unison", "ln", "copy-item")
)

func set(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// budgetUser is the account pid runs as (a variable for the tests).
var budgetUser = procinfo.UserID

// Tool kinds (budgetTool).
const (
	toolViewer = "viewer"
	toolSends  = "sends"
	toolPacks  = "archives"
	toolCopies = "copies"
	toolRuns   = "runs" // an interpreter, a script host, a shell running a script
	toolOther  = "other"
)

// budgetTool is what the reading program does with what it reads. A shell
// that is your terminal's own (Get-Content, type, < file at the prompt) is
// a viewer; any other shell or script host runs a script.
func budgetTool(cls *classify.Classifier, pid uint32, image string, sig provenance.Result, v classify.Verdict) string {
	n := copyName(image)
	switch {
	case budgetSenders[n]:
		return toolSends
	case budgetArchivers[n]:
		return toolPacks
	case budgetCopiers[n]:
		return toolCopies
	case v.Session.PID != 0 && pid == v.Session.PID:
		return toolViewer
	case budgetViewers[n] && (sig.Valid || (cls != nil && !cls.UserWritable(image))):
		return toolViewer // (before ScriptHost: on macOS and Linux that list holds every command-line tool, cat too)
	case classify.ScriptHost(filepath.Base(image)) || classify.ScriptHost(n):
		return toolRuns
	}
	return toolOther
}

// budgetLine is one lineage.
type budgetLine struct {
	key string // what it's counted by
	who string // what the alert calls it: "commands in your terminals"
	// app: a program reading for itself (not a terminal's, an agent's, or a
	// tool reading on a program's behalf): its read is a look like a
	// viewer's, whatever kind of program it is.
	app bool
}

// budgetUnit is one bait place or real app read by a lineage.
type budgetUnit struct {
	key  string // "bait:<sweepUnit>", "store:<app>", "wallet:<name>"
	name string // what the alert calls it
	at   time.Time
}

// budgetBook is the lineages' reads (its own lock: looked at under e.mu).
// Kept on disk in ABA's data folder, administrators only (KeepBudget): a
// restart of the service must not give every lineage a new look.
type budgetBook struct {
	mu    sync.Mutex
	lines map[string][]budgetUnit // lineage -> the units it read this week, first first
	seen  map[string]time.Time    // lineage -> its last read (for budgetMost)
	allow map[string]budgetAllow  // lineage and program (allowKey) -> what Unfreeze once allowed it
	// always: lineage and program -> what Always allow allowed it, from
	// the record (State.BudgetAlways, setAlways): not kept in file.
	always map[string]budgetAllow
	// asked: a scheduled job's question already put, by what it is
	// (starterAsk.prog) and the kind of key: a job nobody has answered is
	// told about once, never every day (round 6). Kept in file.
	asked map[string]time.Time
	file  string // where it's kept ("" in memory only)
}

// budgetAllow is what one Unfreeze once allowed: one program of one
// lineage (allowKey), the units named on the card, until a day after the
// click. Never the whole lineage: a click on your own rsync must not let
// any other command in any terminal take your browsers (re-check 2).
type budgetAllow struct {
	until time.Time
	units map[string]bool
	// lasting: "Always allow this program for these stores" (State.
	// BudgetAlways): no end, and a tool that sends, packs or copies is let
	// read them too.
	lasting bool
	// every: any unit (only the tests of the older rules set it, to reach
	// the rules behind the budget: allowEveryForTest).
	every bool
}

// progID is the program pid (image) as an allowance knows it: its file;
// for an interpreter or a shell, its file and the script it runs (re-check
// 3: "python3 allowed" was every Python script).
//
// Re-check 4: the script as written ("build.py") matched a build.py in any
// folder, and input piped to Python fell back to the interpreter alone. So
// the script is its real file, resolved from the folder the process works
// in, with its size and when it last changed: an edited or replaced script
// is asked about again. With no script file (input piped in, -c or -e
// code, a REPL): that one process only, never a lasting allowance.
func (e *Engine) progID(pid uint32, image string) string {
	if !classify.ScriptHost(filepath.Base(image)) {
		return image
	}
	cmd := e.Ops.CommandLine(pid)
	if m := moduleOf(cmd); m != "" {
		return image + "\x00-m " + m
	}
	s := scriptOf(cmd)
	if !classify.Runtime(image) {
		if s == "" {
			return image
		}
		return image + "\x00" + s // (a tool that reads what it's told: by what it's told)
	}
	if s != "" && s != "-" && !inlineCode(cmd) {
		if !filepath.IsAbs(s) {
			if d := processDir(pid); d != "" {
				s = filepath.Join(d, s)
			}
		}
		if filepath.IsAbs(s) {
			// (Its content, as it is now: an allowance given on it is for
			// that content. Size and date alone: a file swapped for one of
			// the same size, its date set back, kept it. Re-check 5, C3.)
			r := realPath(s)
			if h := hashFile(r); h != "" {
				return image + "\x00" + r + "\x00sha256:" + h
			}
		}
	}
	return image + "\x00" + progOnce + strconv.FormatUint(uint64(pid), 10) + ":" + strconv.FormatInt(e.Ops.CreateTime(pid), 10)
}

// progOnce marks a progID that is one process only (no script file).
const progOnce = "this process only "

// processDir is the folder a process works in ("" if it can't be seen). A
// variable for the tests.
var processDir = procinfo.CurrentDir

// inlineCode reports whether an interpreter's command line runs code given
// on it (-c, -e, --eval) rather than a script file.
func inlineCode(cmd string) bool {
	f := splitArgs(cmd)
	for i := 1; i < len(f); i++ {
		a := f[i]
		if !strings.HasPrefix(a, "-") {
			return false
		}
		if a == "-c" || a == "-e" || a == "-E" || a == "--eval" || a == "-p" || a == "--print" || a == "-Command" || a == "-command" ||
			(a == "-r" && strings.HasPrefix(strings.ToLower(baseName(f[0])), "php")) ||
			(len(a) > 2 && !strings.HasPrefix(a, "--") && strings.HasSuffix(a, "c")) {
			return true
		}
	}
	return false
}

// ProgWords is a program as an allowance knows it (progID), in words.
func ProgWords(prog string) string {
	if img, script, ok := strings.Cut(prog, "\x00"); ok {
		script, _, _ = strings.Cut(script, "\x00")
		return img + " running " + script
	}
	return prog
}

// allowKey is a lineage's program by its file (its identity: the path,
// never its name alone; on Windows and macOS paths are compared without
// case).
func allowKey(line, image string) string {
	return line + "\x00" + strings.ToLower(image)
}

// alertImage is the program an alert is about, by its file ("" if none).
func alertImage(a *alerts.Alert) string {
	if a == nil || a.Process == nil {
		return ""
	}
	return a.Process.Image
}

// allowedLocked reports whether image of line may read unit at at
// (Unfreeze once on a held read naming it, within the day; or Always
// allow). b.mu held.
func (b *budgetBook) allowedLocked(line, image, unit string, at time.Time) bool {
	return b.allowLocked(line, image, unit, at) != nil
}

// allowLocked is the allowance that lets image of line read unit at at,
// nil if none. b.mu held.
func (b *budgetBook) allowLocked(line, image, unit string, at time.Time) *budgetAllow {
	if a, ok := b.always[allowKey(line, image)]; ok && (a.units[unit] || (a.units[anyDevUnit] && devUnit(unit))) {
		return &a
	}
	if a, ok := b.allow[allowKey(line, image)]; ok && at.Before(a.until) && (a.units[unit] || a.every || (a.units[anyDevUnit] && devUnit(unit))) {
		return &a
	}
	return nil
}

// usable reports whether the allowance letting image of line read u may be
// used by this read: under your terminals, a lasting one (Always allow)
// only by a command really typed (typed: the strict test, a typed
// session); re-check 4: an Always allow given to a typed rsync was used by
// an rsync started from tmux new -d. A day's one (Unfreeze once) as before.
func (b *budgetBook) usable(line, image string, u budgetUnit, typed bool) bool {
	if typed || !strings.HasPrefix(line, "terminal:") {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	a, ok := b.allow[allowKey(line, image)]
	return ok && u.at.Before(a.until) && (a.units[u.key] || a.every)
}

// lasting reports whether image of line is always allowed to read unit.
func (b *budgetBook) lasting(line, image, unit string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	a, ok := b.always[allowKey(line, image)]
	return ok && (a.units[unit] || (a.units[anyDevUnit] && devUnit(unit)))
}

// anyDevUnit, among an allowance's units: every kind of developer key. An
// answer to a script's, a job's or an app's question (starterask.go) is
// for its key tools, whichever kinds of key they use: one question, not one
// per kind. Never a login store (a browser's, a chat app's, a wallet).
const anyDevUnit = "store:dev:*"

// setAlways sets the programs always allowed (State.BudgetAlways): the
// record's, in place of what was set before (one taken back is gone).
func (b *budgetBook) setAlways(all []config.BudgetAlways) {
	m := map[string]budgetAllow{}
	for _, x := range all {
		if x.Lineage == "" || x.Image == "" {
			continue
		}
		k := allowKey(x.Lineage, x.Program())
		a := m[k]
		if a.units == nil {
			a = budgetAllow{units: map[string]bool{}, lasting: true}
		}
		for _, u := range x.Units {
			a.units[u] = true
		}
		m[k] = a
	}
	b.mu.Lock()
	b.always = m
	b.mu.Unlock()
}

// note records that line's program image read u at u.at, and says where u
// stands: its place among the lineage's units today (0: the first), the
// units before it, and whether that program may read it (allowedLocked).
func (b *budgetBook) note(line, image string, u budgetUnit) (place int, before []budgetUnit, allowed bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.initLocked()
	if len(b.lines) >= budgetMost {
		oldest, at := "", time.Time{}
		for k, t := range b.seen {
			if oldest == "" || t.Before(at) {
				oldest, at = k, t
			}
		}
		delete(b.lines, oldest)
		delete(b.seen, oldest)
	}
	var kept []budgetUnit
	for _, x := range b.lines[line] {
		if u.at.Sub(x.at) < budgetWeek {
			kept = append(kept, x)
		}
	}
	place = -1
	for i, x := range kept {
		if x.key == u.key {
			place = i
		}
	}
	if place < 0 {
		kept = append(kept, u)
		place = len(kept) - 1
		defer b.saveLocked()
	}
	b.lines[line], b.seen[line] = kept, u.at
	return place, append([]budgetUnit(nil), kept[:place]...), b.allowedLocked(line, image, u.key, u.at)
}

// budgetFile is the book as kept on disk.
type budgetFile struct {
	Lines map[string][]budgetFileUnit `json:"lines"`
	Allow map[string]budgetFileAllow  `json:"allow,omitempty"`
	Asked map[string]time.Time        `json:"asked,omitempty"`
}

type budgetFileUnit struct {
	Key  string    `json:"key"`
	Name string    `json:"name,omitempty"`
	At   time.Time `json:"at"`
}

type budgetFileAllow struct {
	Until time.Time `json:"until"`
	Units []string  `json:"units"`
}

// keep sets where the book is kept and reads what was kept there: reads
// older than a week and allowances past their day are left behind.
func (b *budgetBook) keep(file string, now time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.initLocked()
	b.file = file
	data, err := os.ReadFile(file)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var f budgetFile
	if err := json.Unmarshal(data, &f); err != nil {
		return err
	}
	for line, us := range f.Lines {
		var kept []budgetUnit
		for _, x := range us {
			if x.Key != "" && now.Sub(x.At) < budgetWeek {
				kept = append(kept, budgetUnit{key: x.Key, name: x.Name, at: x.At})
			}
		}
		if len(kept) > 0 && len(b.lines) < budgetMost {
			b.lines[line] = append(kept, b.lines[line]...)
			b.seen[line] = kept[len(kept)-1].at
		}
	}
	for k, t := range f.Asked {
		if len(b.asked) < budgetMost {
			b.asked[k] = t
		}
	}
	for k, a := range f.Allow {
		if now.Before(a.Until) && len(a.Units) > 0 {
			units := map[string]bool{}
			for _, u := range a.Units {
				units[u] = true
			}
			b.allow[k] = budgetAllow{until: a.Until, units: units}
		}
	}
	return nil
}

// saveLocked writes the book where it's kept (b.mu held). A failure only
// means a restart forgets: the reads are still counted in memory.
func (b *budgetBook) saveLocked() {
	if b.file == "" {
		return
	}
	f := budgetFile{Lines: map[string][]budgetFileUnit{}, Allow: map[string]budgetFileAllow{}}
	for line, us := range b.lines {
		for _, x := range us {
			f.Lines[line] = append(f.Lines[line], budgetFileUnit{Key: x.key, Name: x.name, At: x.at})
		}
	}
	for k, a := range b.allow {
		if a.every {
			continue
		}
		fa := budgetFileAllow{Until: a.until}
		for u := range a.units {
			fa.Units = append(fa.Units, u)
		}
		f.Allow[k] = fa
	}
	if len(b.asked) > 0 {
		f.Asked = b.asked
	}
	data, err := json.Marshal(f)
	if err == nil {
		err = writeBudgetFile(b.file, data)
	}
	_ = err
}

// writeBudgetFile writes data to file whole: a new file only its owner can
// read, on disk, then renamed into place.
func writeBudgetFile(file string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(file), "."+filepath.Base(file)+".*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(name, file)
	}
	if err != nil {
		os.Remove(name)
	}
	return err
}

// KeepBudget keeps the lineages' counts and allowances in file (in ABA's
// data folder, administrators only) and reads what's there: the service
// calls it once at its start.
func (e *Engine) KeepBudget(file string) error { return e.budget.keep(file, time.Now()) }

func (b *budgetBook) initLocked() {
	if b.lines == nil {
		b.lines, b.seen, b.allow = map[string][]budgetUnit{}, map[string]time.Time{}, map[string]budgetAllow{}
	}
	if b.asked == nil {
		b.asked = map[string]time.Time{}
	}
}

// wasAsked reports whether the question about prog (a scheduled job) and
// unit was put already; it notes that it is being put now if not.
func (b *budgetBook) wasAsked(prog, unit string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.initLocked()
	k := prog + "\x00" + unit
	if _, ok := b.asked[k]; ok {
		return true
	}
	if len(b.asked) >= budgetMost {
		oldest, at := "", time.Time{}
		for x, t := range b.asked {
			if oldest == "" || t.Before(at) {
				oldest, at = x, t
			}
		}
		delete(b.asked, oldest)
	}
	b.asked[k] = time.Now()
	b.saveLocked()
	return false
}

// held reports whether line's program image reading unit now would be
// held: a unit it hasn't read today, past its look, and not allowed.
// (Records nothing: for a run already told about, handle's early path.)
func (b *budgetBook) held(line, image, unit string, now time.Time) bool {
	if line == "" {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.allowedLocked(line, image, unit, now) {
		return false
	}
	var before []budgetUnit // (the units read before it: its place, as note says)
	for _, x := range b.lines[line] {
		if now.Sub(x.at) >= budgetWeek {
			continue
		}
		if x.key == unit {
			break
		}
		before = append(before, x)
	}
	return budgetOver(before, budgetUnit{key: unit, at: now})
}

// noteHeld records that line's program image read unit at at, and reports
// whether that read is held (budgetOver, not allowed): for a read that
// would fold into the run's look alert (realCaught), which still counts.
func (b *budgetBook) noteHeld(line, image string, u budgetUnit) bool {
	if line == "" {
		return false
	}
	_, before, allowed := b.note(line, image, u)
	return !allowed && budgetOver(before, u)
}

// devBurst reports whether u and the developer key kinds read before it
// today all came within realSpreadWindow: the burst rule's case
// (devkeys.go), which says it in its own words.
func devBurst(before []budgetUnit, u budgetUnit) bool {
	for _, x := range today(before, u.at) {
		if devUnit(x.key) && u.at.Sub(x.at) > realSpreadWindow {
			return false
		}
	}
	return true
}

// today is the units of before read within a day of at.
func today(before []budgetUnit, at time.Time) []budgetUnit {
	var out []budgetUnit
	for _, x := range before {
		if at.Sub(x.at) < budgetDay {
			out = append(out, x)
		}
	}
	return out
}

// budgetWhen is how the alert says when before was read ("today", or
// "this week" for a lineage held by its week).
func budgetWhen(before []budgetUnit, at time.Time) string {
	if len(today(before, at)) < len(before) {
		return "this week"
	}
	return "today"
}

// devUnit reports whether a unit is a kind of developer key.
func devUnit(key string) bool { return strings.HasPrefix(key, "store:dev:") }

// budgetOver reports whether u, read after before (the lineage's units this
// week, in order), is past what a lineage may read without being held: a
// second unit in a day, all developer key kinds counting as one; a third
// developer key kind in a day; or a third unit in a week.
func budgetOver(before []budgetUnit, u budgetUnit) bool {
	count := func(units []budgetUnit) (others, kinds int) {
		dev := false
		for _, x := range units {
			switch {
			case x.key == u.key:
			case devUnit(x.key):
				kinds++
				if !dev && !devUnit(u.key) {
					others++ // (developer keys: one unit against the rest)
				}
				dev = true
			default:
				others++
			}
		}
		return others, kinds
	}
	others, kinds := count(today(before, u.at))
	week, _ := count(before)
	return others >= budgetLooks || (devUnit(u.key) && kinds+1 >= budgetDevKinds) || week+1 >= budgetWeekUnits
}

// allowFor lets line's program image read units for a day from at
// (Unfreeze once on its held read, which named them).
func (b *budgetBook) allowFor(line, image string, units []string, at time.Time) {
	if line == "" || image == "" || len(units) == 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.initLocked()
	k := allowKey(line, image)
	a := b.allow[k]
	if a.units == nil || !at.Before(a.until) {
		a.units = map[string]bool{}
	}
	for _, u := range units {
		a.units[u] = true
	}
	if until := at.Add(budgetDay); until.After(a.until) {
		a.until = until
	}
	b.allow[k] = a
	b.saveLocked()
}

// budgetMild reports whether v is a verdict the budget is about: one that
// would let the read go with a warning or a note. Not one the system or
// you settled (your rule, the system's own programs, the genuine app at
// home in its decoy, the browser's fake profile and its host policy, a
// file you opened yourself), and not a critical one.
func budgetMild(v classify.Verdict) bool {
	return v.Tier != config.TierCritical && !v.Ignored && !v.Builtin && !v.ByRule && !v.DecoyOwner && !v.Host && !v.Yours && !v.KeepRunning
}

// knownImporters are the signers whose programs read other apps' logins as
// their work: browsers and password managers importing them.
const knownImporters = "google|mozilla|microsoft|apple inc|opera norway|opera software|brave software|vivaldi technologies|yandex|" +
	"agilebits|1password|bitwarden|dashlane|keeper security|lastpass|logmeonce|proton ag|nord security|siber systems|sinew software"

// knownImporter reports whether signer is a browser's or a password
// manager's.
func knownImporter(signer string) bool { return provenance.SignedBy(signer, knownImporters) }

// terminalHosts are the programs a terminal session runs in: a command with
// one of them above it is your terminals' (lineageOf), even when the
// classifier didn't take it for typed.
//
// Not a console's host (conhost, OpenConsole) or sshd: they host any
// console program, not the person's terminal (re-check 3: `conhost.exe
// <cmd>` made anything "your terminals"). A command typed in a console or
// over SSH is the terminals' by the classifier's own session (v.Session).
var terminalHosts = set("terminal", "iterm2", "gnome-terminal-server", "konsole", "kitty", "alacritty", "wezterm-gui", "wezterm",
	"xterm", "urxvt", "rxvt", "st", "foot", "tilix", "terminator", "xfce4-terminal", "mate-terminal", "lxterminal", "qterminal",
	"warp", "hyper", "tabby", "ghostty", "tmux", "screen", "zellij", "windowsterminal", "mintty")

// versionPart matches a folder named for a version: app-1.0.9, 1.2.3, 8,
// 132.0.6834.83.
var versionPart = regexp.MustCompile(`^(app-)?v?\d+([._-]\d+)*([._-][a-z0-9]+)?$`)

// productDir is the folder a program's product lives in: its folder, less
// version folders below it; an app bundle's own folder on macOS.
func productDir(image string) string {
	if i := strings.Index(strings.ToLower(image), ".app/"); i > 0 {
		return image[:i+4]
	}
	d := parentDir(image)
	for {
		b := strings.ToLower(baseName(d))
		up := parentDir(d)
		if up == d || !versionPart.MatchString(b) {
			return d
		}
		d = up
	}
}

// lineageOf is the lineage of the reader pid (image, signed as sig, started
// at ct) whose verdict is v.
func (e *Engine) lineageOf(cls *classify.Classifier, v classify.Verdict, pid uint32, ct int64, image string, sig provenance.Result, user string) budgetLine {
	if v.Agent != "" {
		return budgetLine{key: "agent:" + strings.ToLower(v.Agent), who: v.Agent}
	}
	if v.AgentScoped != "" {
		// (A coding agent's read its trust doesn't cover: still the agent's,
		// counted with the rest of its own. Its session is the agent's
		// process, not a terminal: VS Code's first key was held as "a
		// second secret today" for reads typed in Terminal earlier, final
		// Mac test.)
		return budgetLine{key: "agent:" + strings.ToLower(v.AgentScoped), who: v.AgentScoped}
	}
	if ended := ct != 0 && e.Ops.CreateTime(pid) != ct; !ended && cls != nil && !terminalHosts[copyName(image)] &&
		cls.Environ != nil && cls.Environ(pid) != nil && ownApp(cls, image, sig) && !e.drivenAppAt(cls, pid, ct, false, image) && !e.drivenAbove(cls, pid, image) {
		// An app in its own right (an installed editor, a browser: see
		// classify.OwnApp) counts as itself, whatever started it: a
		// terminal's count is for the commands and scripts run in it, not
		// for the apps opened from it. VS Code opened with `code` typed in
		// Konsole was held as the terminals' second secret (final test
		// phase, Fedora). The same key as when it's opened from the menu.
		// Not an app started to run someone else's code (run as plain
		// Node, a script or debugger option: drivenApp): that's the
		// command typed, not the app. Nor one that had ended before it
		// was judged, or whose environment can't be read: how it was
		// started can't be told.
		return programLine(cls, image, sig, cls.SystemBinary(image) || classify.OSVendorSigned(sig), image)
	}
	terminal := budgetLine{key: "terminal:" + user, who: "commands run in your terminals"}
	if v.Session.PID != 0 {
		return terminal
	}
	// (The classifier's view of what started it: on the instant path, the
	// record as far as it has got, never waiting for it.)
	chain := []procinfo.Ancestor{{PID: pid, Image: image, CreateTime: ct}}
	switch {
	case ct != 0 && e.Ops.CreateTime(pid) != ct:
		chain = append(chain, e.exitedAncestors(pid, ct)...)
	case cls != nil && cls.Ancestors != nil:
		chain = append(chain, cls.Ancestors(pid)...)
	default:
		chain = append(chain, e.ancestors(pid)...)
	}
	up, _ := e.uncut(pid, ct, chain[1:])
	up, _ = reportSure(up) // (candidate 4's starter rule, step 11: never keyed on a link only the start reports name)
	chain = append(chain[:1], up...)
	// (A program nothing vouches for whose chain is cut (its starter went
	// away and ABA's record didn't see it start): every such read of the
	// account is one stranger's. Re-check 5.)
	if e.stranger(cls, chain[0]) {
		for _, a := range chain[1:] {
			if reparenter(a) && a.Unconfirmed {
				return unknownStarter(user)
			}
			if !e.stranger(cls, a) {
				break
			}
		}
	}
	for _, a := range chain {
		// (By name AND place: a file merely named tmux in your home folder
		// isn't your terminals, re-check 2.)
		if terminalHosts[copyName(a.Image)] && vouchedPlace(cls, a.Image, e.ancestorSig(a)) {
			return terminal
		}
	}
	// The program behind it: the first one up the chain that isn't the
	// system's own tool or a script host.
	who, whoSig := "", sig
	fromScript := false
	for i, a := range chain {
		if a.Image == "" {
			continue
		}
		s := sig
		if i > 0 {
			s = e.ancestorSig(a) // (what it runs: candidate 4, step 7)
		}
		if classify.ScriptHost(filepath.Base(a.Image)) || (cls != nil && cls.SystemBinary(a.Image)) || classify.OSVendorSigned(s) {
			fromScript = fromScript || (i > 0 && classify.ScriptHost(filepath.Base(a.Image)))
			continue
		}
		who, whoSig = a.Image, s
		// (A program nothing vouches for, started by another such program:
		// the reads are the topmost one's. One stealer starting six helpers,
		// or six copies of itself, is one lineage, not six looks; re-check
		// 4's bound per attacker, ownerstart.go.)
		for j := i + 1; j < len(chain) && e.stranger(cls, procinfo.Ancestor{PID: chain[i].PID, Image: who, CreateTime: chain[i].CreateTime}); j++ {
			if !e.stranger(cls, chain[j]) {
				break
			}
			who, whoSig = chain[j].Image, e.ancestorSig(chain[j])
		}
		break
	}
	system := false
	// (A system tool nobody listed, started from a script, is the script's:
	// counted with the system's own tools, not as itself, or a script could
	// take a new look with each tool it runs.)
	if who == "" && !fromScript && !classify.ScriptHost(filepath.Base(image)) {
		// An installed program (in a folder only an administrator writes
		// to, or signed by the system's maker) started by the system:
		// reading for itself, counted as itself (its own file: System32
		// holds hundreds of programs).
		who, whoSig, system = image, sig, true
	}
	if who == "" {
		// Only the system's own tools and script hosts, as far as ABA can
		// see: counted together, per user (a helper per read adds up).
		return budgetLine{key: "system:" + user, who: "the system's own tools (" + baseName(image) + ")"}
	}
	return programLine(cls, who, whoSig, system, image)
}

// programLine is the lineage of the program who (checked as whoSig; system:
// the system's own, counted by its file) behind a read by image.
func programLine(cls *classify.Classifier, who string, whoSig provenance.Result, system bool, image string) budgetLine {
	signer := "unsigned"
	if whoSig.Valid && whoSig.Signer != "" {
		signer = strings.ToLower(whoSig.Signer)
	}
	dir := productDir(who)
	switch {
	case !whoSig.Valid || system:
		dir = who // (unsigned, or the system's: the file itself)
	case cls != nil && cls.UserWritable(who):
		// (Signed, in a folder you can write to: by its signer alone, or
		// four copies in four folders get four looks.)
		dir = "a folder you can write to"
	}
	return budgetLine{key: "program:" + signer + "|" + strings.ToLower(dir), who: baseName(who), app: who == image}
}

// budgetStoreUnit is the unit a read of real store r counts as.
func budgetStoreUnit(r *detect.RealStore, at time.Time) budgetUnit {
	if r.Kind == baits.StoreWallet && r.In != "" {
		return budgetUnit{key: "wallet:" + strings.ToLower(r.Name), name: r.Name, at: at}
	}
	if r.Dev != "" {
		// (Developer keys are one unit: a deploy tool reads SSH and cloud
		// keys together as its work. With a browser's or a wallet's they're
		// two.)
		return budgetUnit{key: "store:dev:" + r.Dev, name: r.Name, at: at}
	}
	return budgetUnit{key: "store:" + appOf(r), name: r.Name, at: at}
}

// budgetBait is v for a read of the bait baitID (at path) by pid, with the
// budget applied: v itself for the lineage's one look, or when it's
// allowed today; held (critical, "Was this you?") past it. A tool that
// sends what it reads elsewhere gets no look.
func (e *Engine) budgetBait(cls *classify.Classifier, v classify.Verdict, pid uint32, ct int64, image string, sig provenance.Result, user, baitID, path string, now time.Time) classify.Verdict {
	if !budgetMild(v) || baitID == "" || (cls != nil && cls.BudgetExempt(image, pid, &sig)) {
		return v // (a backup, sync or security tool ABA knows, or one you said was yours: as before)
	}
	if v.AgentSearch != nil {
		// (A coding agent's own search that reached a trap file: ended and
		// counted by agentsearch.go, never counted here, as the second-bait
		// rule never counted it. combine-e, candidate 4's ca5d4c44.)
		return v
	}
	line := e.lineageOf(cls, v, pid, ct, image, sig, user)
	v.Lineage = line.key
	// (A bait counts as the sweep counts it, each app's data is one:
	// sweepUnit; your plain bait files count per folder: budgetBaitUnit.)
	unitKey := sweepUnit(baitID)
	name := ""
	if names := e.unitNames([]string{unitKey}); len(names) > 0 {
		name = names[0]
	}
	if unitKey == filesUnit && path != "" && !v.ReaderKeeps {
		name += " in " + baseName(parentDir(path))
	}
	if v.ReaderKeeps {
		path = "" // (a backup or a cloud drive ABA knows, OneDrive syncing your folders: your files are one)
	}
	u := budgetUnit{key: budgetBaitUnit(baitID, path), name: name, at: now}
	prog := e.progID(pid, image)
	_, before, allowed := e.budget.note(line.key, prog, u)
	allowed = allowed && e.budget.usable(line.key, prog, u, v.Session.PID != 0)
	if allowed {
		e.Ops.Logf("%s (pid %d) read %s: let run today on it (Unfreeze once): not held", image, pid, name)
		return v
	}
	tool := budgetTool(cls, pid, image, sig, v)
	if !budgetOver(before, u) && tool != toolSends && tool != toolPacks && tool != toolCopies {
		return v
	}
	return budgetHeld(v, line, before, u, tool, image, prog)
}

// budgetBaitUnit is the budget's unit for a read of the bait baitID at
// path: an app's data is one (sweepUnit); your plain bait files are one
// per folder (re-check 2: one for all of them let a program read every
// folder's on its one look). The sweep still counts them all as one.
func budgetBaitUnit(baitID, path string) string {
	if u := sweepUnit(baitID); u != filesUnit || path == "" {
		return "bait:" + u
	}
	return "bait:" + filesUnit + ":" + strings.ToLower(parentDir(path))
}

// budgetPath is the path a bait read counts by (budgetBaitUnit): none for
// a backup or a cloud drive ABA knows (v.ReaderKeeps).
func budgetPath(v classify.Verdict, path string) string {
	if v.ReaderKeeps {
		return ""
	}
	return path
}

// budgetHeld is the held verdict: line read name past its look (before: what
// it read earlier today), with tool (budgetTool) reading it.
func budgetHeld(v classify.Verdict, line budgetLine, before []budgetUnit, u budgetUnit, tool, image, prog string) classify.Verdict {
	name := u.name
	var names, units []string
	for _, b := range before {
		names, units = append(names, b.name), append(units, b.key)
	}
	var why string
	switch {
	case len(before) == 0 && tool == toolSends:
		why = fmt.Sprintf("Was this you? %s (%s) read %s, and it sends what it reads to another computer. Your secrets leaving this computer is what a stealer does, so it gets no free look", line.who, baseName(image), name)
	case len(before) == 0 && (tool == toolPacks || tool == toolCopies):
		why = fmt.Sprintf("Was this you? %s (%s) read %s, and it %s. Your secrets carried off in one go is what a stealer does, so it gets no free look", line.who, baseName(image), name,
			map[string]string{toolPacks: "packs what it reads into an archive", toolCopies: "copies what it reads elsewhere"}[tool])
	default:
		why = fmt.Sprintf("Was this you? %s read %s %s, then %s (%s). ABA lets one look go, whoever asks; a second secret in a day, or a third in a week, is held. If it was you, unfreeze it once: it finishes, and these may read for the rest of the day",
			line.who, strings.Join(names, ", "), budgetWhen(before, u.at), name, baseName(image))
	}
	if v.Typed {
		why += ". (This looks like something typed in your terminal; ABA can't tell typing from a program that types.)"
	}
	mark := &classify.BudgetMark{Lineage: line.key, Who: line.who, Read: append(names, name), Tool: tool, Program: baseName(image), Typed: v.Typed,
		Image: image, Prog: prog, Units: append(units, u.key), Week: budgetWhen(before, u.at) != "today"}
	// (Agent names who it was; NoStop, the agent's pass, isn't carried.)
	out := classify.Verdict{Tier: config.TierCritical, Budget: mark, Lineage: line.key, Typed: v.Typed, Session: v.Session,
		Agent: v.Agent, Reader: v.Reader, ReaderKeeps: v.ReaderKeeps, Evasion: v.Privilege != "", Privilege: v.Privilege, Starter: v.Starter, ExitedStarter: v.ExitedStarter,
		Reasons: append([]string{why}, v.Reasons...)}
	return out
}

// budgetReal decides about a read of your real data r by pid (verdict v)
// for the guard (realread.go): "" let it be (a line in the log), "look" the
// one warned look, else why it's acted on (held). Never the app's own
// program (realOwner, before this).
//
// A login store (a browser's, a wallet, a chat app's, the keychain): a
// viewer's read is the look, anything else is acted on at its first read
// (an interpreter, an archiver, a sync tool, a program that isn't a
// viewer), and so is a program the judge rates critical. Developer keys:
// SDKs inside scripts read them as their work (boto3, Terraform), so any
// reader gets the look there, except a tool that sends, archives or copies
// them, which is acted on at once. Past the look, a second unit is held.
func (e *Engine) budgetReal(cls *classify.Classifier, v classify.Verdict, oa *detect.Access, image string, sig provenance.Result) string {
	if v.Ignored || v.Builtin || v.ByRule || v.DecoyOwner || v.Host || v.Yours || (cls != nil && cls.BudgetExempt(image, oa.PID, &sig)) || !e.realSweepable(oa) {
		return "" // (as before: see budgetMild; a backup, sync or security tool ABA knows)
	}
	if v.AgentSearch != nil {
		return "" // (a coding agent's own search: agentsearch.go counts it, never the budget; combine-e)
	}
	at := oa.Time
	if at.IsZero() {
		at = time.Now()
	}
	line := e.lineageOf(cls, v, oa.PID, readerCT(e.Ops, oa), image, sig, oa.UserID)
	if oa.Real.CountAs != "" {
		line = budgetLine{key: oa.Real.CountAs, who: oa.Real.CountAsWho}
	}
	u := budgetStoreUnit(oa.Real, at)
	prog := e.progID(oa.PID, image)
	if oa.Real.AskProg != "" {
		prog = oa.Real.AskProg // (what its question allows: starterask.go)
	}
	_, before, allowed := e.budget.note(line.key, prog, u)
	allowed = allowed && e.budget.usable(line.key, prog, u, v.Session.PID != 0)
	oa.Real.Lineage, oa.Real.Who = line.key, line.who
	tool := budgetTool(cls, oa.PID, image, sig, v)
	if line.app && tool == toolOther && v.Tier != config.TierCritical {
		tool = toolViewer // (an app reading for itself: its one look, item 7 of the design)
	}
	dev := oa.Real.Dev != ""
	carries := (tool == toolSends || tool == toolPacks || tool == toolCopies) && !oa.Real.Owner
	if allowed && (dev || !carries || e.budget.lasting(line.key, prog, u.key)) {
		// (Even let run, a tool that sends, packs or copies is held at its
		// first read of a login store: a click on a look must not turn into
		// a day of carrying browsers away. "Always allow" is for that.)
		e.Ops.Logf("%s (pid %d) read %s (%s): let run today on it (Unfreeze once): noted", image, oa.PID, oa.Path, oa.Real.Name)
		return ""
	}
	var names, units []string
	for _, b := range before {
		names, units = append(names, b.name), append(units, b.key)
	}
	oa.Real.BudgetRead, oa.Real.BudgetTool, oa.Real.BudgetUnits, oa.Real.BudgetProg = append(names, oa.Real.Name), tool, append(units, u.key), prog
	if oa.Real.Ask != "" {
		// (The question of something the person set up, at its limit
		// (realread.go): a scheduled job's first read of a kind is told
		// once; a typed command's or a system-wide app's is held until
		// answered.)
		if oa.Real.Ask == askJob && !budgetOver(before, u) || oa.Real.Ask == askUserApp && !userAppHeld(before, u) {
			// (An app installed just for you: kinds one and two told; the
			// third within a day held, unanswered: starterask.go.)
			return "look"
		}
		return fmt.Sprintf("%s read %s %s, then %s", line.who, strings.Join(names, ", "), budgetWhen(before, u.at), oa.Real.Name)
	}
	switch {
	case dev && !carries && oa.Real.CountAs == "" && v.Tier == config.TierCritical && e.devFrom(cls, oa, image) != "" && (!budgetOver(before, u) || devBurst(before, u)):
		return "" // (from where stealers come from: the burst of developer keys, devkeys.go, in its words; spread out, held here)
	case budgetOver(before, u):
		return fmt.Sprintf("%s read %s %s, then %s", line.who, strings.Join(names, ", "), budgetWhen(before, u.at), oa.Real.Name)
	case carries:
		return fmt.Sprintf("%s (%s) %s: held at its first read", baseName(image), line.who, map[string]string{toolSends: "sends what it reads to another computer", toolPacks: "packs what it reads into an archive", toolCopies: "copies what it reads elsewhere"}[tool])
	case !dev && v.Agent != "":
		// (A coding agent has no business in your logins: what it's told
		// to do can come from a web page or a file it read. Its developer
		// keys get the look, shown in the app.)
		return fmt.Sprintf("%s, a coding agent, read a login store: held at its first read", v.Agent)
	case !dev && (line.app || (strings.HasPrefix(line.key, "terminal:") && v.Session.PID == 0)) && sig.Valid && cls != nil && cls.UserWritable(image) && !knownImporter(sig.Signer):
		// (A signature buys a program reading for itself, from a folder you
		// can write to, no look at your logins: certificates are bought and
		// stolen. Browsers and password managers import from each other as
		// their work. A command typed in your terminals is the terminals';
		// one that only got there by what started it (tmux new -d, open -a
		// Terminal) isn't typed, and is held the same: re-check 3.)
		return fmt.Sprintf("%s is signed, but it runs from a folder any program of yours can write to, and it read a login store: held at its first read", baseName(image))
	case dev && tool == toolRuns && e.installStep(cls, oa.PID) != "":
		// (The classic stolen package: its install script reads your keys
		// as the package goes in. The package manager's own login is its
		// owner's, devowner.go.)
		return fmt.Sprintf("%s ran %s, and it read your developer keys: held at its first read", baseName(image), e.installStep(cls, oa.PID))
	case dev:
		// The one look, told as a quiet warning (SDKs inside scripts read
		// them as their work; a third kind is held).
		e.Ops.Logf("%s (pid %d) read %s (%s): the one look of %s today (developer keys)", image, oa.PID, oa.Path, oa.Real.Name, line.who)
		return "look"
	case v.Tier == config.TierCritical && (tokenStore(oa.Real) || v.Untrusted != nil):
		return "" // (frozen at this first read by the guard's own rules, in their words: realSpreads, untrusted.go)
	case v.Tier == config.TierCritical:
		return fmt.Sprintf("%s: nothing vouches for it, and it read a login store at its first read", baseName(image))
	case tool != toolViewer:
		return fmt.Sprintf("%s (%s) isn't a viewer, and nothing but the app itself reads a login store", baseName(image), line.who)
	}
	return "look"
}

// realSweepable is sweepable for oa, a read of your real data: also a read
// at the question of something the person set up (oa.Real.Ask, decided by
// what started the key's own tool), wherever it runs: a scheduled job of
// theirs run whether they're signed in or not runs in Windows' session 0,
// or with full rights, and its question was decided, then never shown
// (Windows run 2026-12-15, line 4). Never ABA's own test.
func (e *Engine) realSweepable(oa *detect.Access) bool {
	if e.sweepable(oa.PID) {
		return true
	}
	if oa.Real == nil || oa.Real.Ask == "" {
		return false
	}
	tr := e.Ops.PendingTest()
	return tr == nil || tr.PID != oa.PID
}

// budgetRealVerdict is v for a read of your real data the guard handed on
// (budgetReal decided it): the look stays a warning; a held read is
// critical, "Was this you?".
func budgetRealVerdict(v classify.Verdict, oa *detect.Access, image string) classify.Verdict {
	r := oa.Real
	if r == nil || r.Budget == "" {
		return v
	}
	v.Lineage = r.Lineage
	if r.Ask != "" {
		return askVerdict(v, oa, image)
	}
	if r.Budget == "look" && r.AddOnHost != "" {
		// (A coding agent's add-on host at the keychain, its one look
		// today: let go and noted, in the history quietly, no
		// notification. Not the agent scope's critical: addonlook.go.)
		v.Tier = config.TierWarn
		v.Reasons = []string{baseName(image) + ", the part of " + r.AddOnHost + " that runs add-ons (extensions), read " + r.Name + ": its one look today, let go and noted. A second, different secret the same day is held"}
		return v
	}
	if r.Budget == "look" {
		// (A developer key's look is a warning whoever reads it: a program
		// of yours nobody signed reading one key kind was a line in the log
		// before; from where stealers come from it's the burst rule's.)
		if v.Tier == config.TierInfo || v.Tier == "" || (r.Dev != "" && v.Tier == config.TierCritical) {
			v.Tier = config.TierWarn
		}
		return v
	}
	why := "Was this you? " + r.Budget + ". Your real passwords, cookies, wallets and keys are read by their own app, nothing else. If it was you, unfreeze it once: it finishes, and these may read for the rest of the day"
	clear := clearCut(v) != "" && r.AddOnHost == "" // (a coding agent's own app's add-on host: its question, with Unfreeze once)
	if clear {
		// (A reader nothing vouches for: the stealer advice first, and no
		// offer to let it read for the day.)
		why = r.Budget + ". A program nothing vouches for reading your real logins is how a stealer works: kill it, and if you don't know it, change the passwords of what it read, from another device"
	}
	if v.Typed {
		why += ". (This looks like something typed in your terminal; ABA can't tell typing from a program that types.)"
	}
	read := r.BudgetRead
	if len(read) == 0 {
		read = []string{r.Name}
	}
	mark := &classify.BudgetMark{Lineage: r.Lineage, Who: r.Who, Read: read, Tool: r.BudgetTool, Program: baseName(image), Typed: v.Typed,
		Image: image, Prog: r.BudgetProg, Units: r.BudgetUnits, Week: strings.Contains(r.Budget, " this week, then "), Clear: clear}
	return classify.Verdict{Tier: config.TierCritical, Budget: mark, Lineage: r.Lineage, Typed: v.Typed, Session: v.Session,
		Agent: v.Agent, Reader: v.Reader, ReaderKeeps: v.ReaderKeeps, Evasion: v.Privilege != "", Privilege: v.Privilege, Starter: v.Starter, ExitedStarter: v.ExitedStarter,
		RealData: v.RealData, Reasons: []string{why}} // (not the tool's own reasons: it's the script's, job's or app's question)
}

// askVerdict is v for a read at the question of something the person set
// up (starterask.go): held (a scheduled job's first: told), in plain
// words, with Always allow for exactly that script, job or app. Never
// told as a stealer unless another sign says so (an escape, a raise).
func askVerdict(v classify.Verdict, oa *detect.Access, image string) classify.Verdict {
	r := oa.Real
	read := r.BudgetRead
	if len(read) == 0 {
		read = []string{r.Name}
	}
	tier := config.TierCritical
	if r.Budget == "look" {
		tier = config.TierWarn
	}
	clear := v.Privilege != "" || v.Untrusted != nil
	units := append(append([]string(nil), r.BudgetUnits...), anyDevUnit)
	mark := &classify.BudgetMark{Lineage: r.Lineage, Who: r.Who, Read: read, Tool: r.BudgetTool, Program: baseName(image), Typed: v.Typed,
		Image: image, Prog: r.AskProg, Units: units, Clear: clear, Ask: r.Ask, AskName: r.AskName, AskWhere: r.AskWhere}
	why := askWords(r.Ask, r.AskName, r.AskWhere, read)
	if clear {
		mark.Ask = "" // (another sign: no offer for good)
	}
	return classify.Verdict{Tier: tier, Budget: mark, Lineage: r.Lineage, Typed: v.Typed, Session: v.Session,
		Agent: v.Agent, Reader: v.Reader, ReaderKeeps: v.ReaderKeeps, Evasion: v.Privilege != "", Privilege: v.Privilege, Starter: v.Starter, ExitedStarter: v.ExitedStarter,
		RealData: v.RealData, Reasons: append([]string{why}, v.Reasons...)}
}
