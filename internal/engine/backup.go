package engine

import (
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// A backup you said was yours (R5 from the Windows test, and the same on
// Linux and macOS).
//
// Your scheduled backup script runs robocopy (tar, rsync, ditto) over your
// Documents, where baits are. The first run is caught: a script nobody
// vouches for having a copy tool read your password files is what a
// stealer does. You answer "It's mine", and ABA remembers that backup:
// the script (that exact file) or the scheduler that started the tool,
// the tool, its exact command, and the folders that command names
// (trust.Rule, config.IgnoreRule.Starter and Folders). The next run is
// quiet on every path: frozen in its open, judged from Windows' event log,
// as a sweep, and when the tool has already finished by the time ABA
// judges it.
//
// That last one needs what ABA saw of the tool while it ran: Windows'
// record of process starts keeps no command line, and the tool's number
// may be someone else's by then. So every copy tool seen opening a bait
// is noted the moment it's seen (the instant path on Windows, the
// service's look at a bait open on macOS and Linux): when it started,
// its exact command, and what started it. A tool that has exited is
// matched by its number and when it started, never its number alone.

// seenReader is what ABA saw of a copy tool opening a bait while it ran.
type seenReader struct {
	ct      int64 // when it started (Ops.CreateTime's unit)
	image   string
	cmd     string // its exact command line
	starter string // what started it (see Engine.liveStarter)
	// starterCmd is that starter's own command line, as it was started
	// (passwords taken out); "" not seen.
	starterCmd string
	// Resolved in the reader's mount namespace while its identity was known.
	deployedScript string
	// script: the script it ran for (toolScript), as seen while it ran: the
	// alert names it even when, by then, ABA can't find it any more
	// (seenScript).
	script *alerts.Hosted
	at     time.Time
}

// seenKeep is how long what was seen of a copy tool is kept.
const seenKeep = 10 * time.Minute

type seenReaders struct {
	mu sync.Mutex
	m  map[uint32]seenReader
	// cmds: the command lines of plain readers (cat, head: classify.
	// FixedArgs) seen while held in their open, for one that has ended
	// before it is judged in full (an `npm run` that cats a file): "It's
	// mine" remembers that exact command. Its starter is looked up as
	// for any reader.
	cmds map[uint32]seenReader
}

// NoteReader notes what a process that opened a bait is, while it runs,
// when it's a copy or archive tool (see the top of this file). For the
// services of macOS and Linux, at the moment they see the open.
func (e *Engine) NoteReader(pid uint32) {
	if image, err := e.Ops.ImagePath(pid); err == nil && image != "" {
		e.noteReader(pid, image)
	}
}

func (e *Engine) noteReader(pid uint32, image string) {
	if pid != 0 && classify.FixedArgs(image) && !classify.CopyTool(image) {
		e.noteCmd(pid, image)
		return
	}
	if pid == 0 || !e.copyRun(pid, image, 0) {
		return
	}
	ct := e.Ops.CreateTime(pid)
	if ct == 0 {
		return
	}
	if _, ok := e.seenOf(pid, ct); ok {
		return
	}
	cmd := e.Ops.CommandLine(pid)
	starter, starterCmd, script, deployed := e.liveStarterScript(pid, image, ct)
	if e.Ops.CreateTime(pid) != ct {
		return // (ended meanwhile: what was read may be another process's)
	}
	now := time.Now()
	e.seenR.mu.Lock()
	defer e.seenR.mu.Unlock()
	if e.seenR.m == nil {
		e.seenR.m = map[uint32]seenReader{}
	}
	for p, r := range e.seenR.m {
		if now.Sub(r.at) > seenKeep {
			delete(e.seenR.m, p)
		}
	}
	e.seenR.m[pid] = seenReader{ct: ct, image: image, cmd: cmd, starter: starter, starterCmd: starterCmd, script: script, deployedScript: deployed, at: now}
}

// noteCmd keeps the command line of the plain reader pid (see
// seenReaders.cmds), the process it is now.
func (e *Engine) noteCmd(pid uint32, image string) {
	ct := e.Ops.CreateTime(pid)
	if ct == 0 {
		return
	}
	cmd := e.Ops.CommandLine(pid)
	var starter, starterCmd string
	if plainReaderStarter(image) {
		// (and what started it, while it is held: a script of the
		// person's own that "It's mine" remembers it by, engine.go)
		starter, starterCmd = e.quickStarter(pid, image, ct)
	}
	if cmd == "" || e.Ops.CreateTime(pid) != ct {
		return // (ended meanwhile: the words may be another process's)
	}
	now := time.Now()
	e.seenR.mu.Lock()
	defer e.seenR.mu.Unlock()
	if e.seenR.cmds == nil {
		e.seenR.cmds = map[uint32]seenReader{}
	}
	for p, r := range e.seenR.cmds {
		if now.Sub(r.at) > seenKeep {
			delete(e.seenR.cmds, p)
		}
	}
	e.seenR.cmds[pid] = seenReader{ct: ct, image: image, cmd: cmd, starter: starter, starterCmd: starterCmd, at: now}
}

// quickStarter is liveStarter for a reader held in an instant decision:
// never waiting for ABA's record of process starts to catch up (see
// instantView). "" when the record was still behind.
func (e *Engine) quickStarter(pid uint32, image string, ct int64) (string, string) {
	if h := e.toolScript(pid, image, false, ct); h != nil && h.Path != "" {
		return h.Path, e.hostCmd(h)
	}
	lineage, late := e.Ops.Lineage, false
	if q, ok := e.Ops.(quickLineage); ok {
		lineage = func(p uint32, c int64) []procinfo.Ancestor {
			out, l := q.LineageNow(p, c)
			late = late || l
			return out
		}
	}
	parents, _ := reportSure(e.ancestorsBy(pid, lineage))
	if late || len(parents) == 0 || parents[0].Image == "" {
		return "", ""
	}
	return parents[0].Image, e.ancestorCmd(parents[0])
}

// seenPlainStarter is what started the plain reader pid (the process that
// started at ct), as seen while it was held (noteCmd; Linux only).
func (e *Engine) seenPlainStarter(pid uint32, ct int64) (string, string, bool) {
	if ct == 0 {
		return "", "", false
	}
	e.seenR.mu.Lock()
	defer e.seenR.mu.Unlock()
	r, ok := e.seenR.cmds[pid]
	if !ok || r.ct != ct || r.starter == "" {
		return "", "", false
	}
	return r.starter, r.starterCmd, true
}

// seenCmd is the command line kept for the plain reader pid, the process
// that started at ct.
func (e *Engine) seenCmd(pid uint32, ct int64) (string, bool) {
	if ct == 0 {
		return "", false
	}
	e.seenR.mu.Lock()
	defer e.seenR.mu.Unlock()
	r, ok := e.seenR.cmds[pid]
	if !ok || r.ct != ct {
		return "", false
	}
	return r.cmd, true
}

// seenOf is what was seen of pid, the process that started at ct.
func (e *Engine) seenOf(pid uint32, ct int64) (seenReader, bool) {
	if ct == 0 {
		return seenReader{}, false
	}
	e.seenR.mu.Lock()
	defer e.seenR.mu.Unlock()
	r, ok := e.seenR.m[pid]
	if !ok || r.ct != ct {
		return seenReader{}, false
	}
	return r, true
}

// seenAround is what was seen of a copy tool with pid's number that had
// exited when a read at `at` was reported, where nothing else (no running
// process, no record of process starts) can say when it started: the one
// seen opening a bait within moments of that read, with that program's
// file where the report names one.
func (e *Engine) seenAround(pid uint32, image string, at time.Time) (seenReader, bool) {
	e.seenR.mu.Lock()
	defer e.seenR.mu.Unlock()
	r, ok := e.seenR.m[pid]
	if !ok || at.IsZero() || r.at.Sub(at) > 5*time.Second || at.Sub(r.at) > 30*time.Second {
		return seenReader{}, false
	}
	if image != "" && !strings.EqualFold(filepath.Base(image), filepath.Base(r.image)) {
		return seenReader{}, false
	}
	return r, true
}

// liveStarter is what started a copy tool that is running (pid, started
// at ct): the script behind it (toolScript), else the program that
// started it (a scheduler, a terminal's shell), and the command line that
// one was started with (the script's program: powershell -File backup.ps1
// -Dest D:\b). "" when ABA can't tell.
func (e *Engine) liveStarter(pid uint32, image string, ct int64) (path, cmd string) {
	path, cmd, _, _ = e.liveStarterScript(pid, image, ct)
	return path, cmd
}

// liveStarterScript is liveStarter with the script, when it's one.
func (e *Engine) liveStarterScript(pid uint32, image string, ct int64) (path, cmd string, script *alerts.Hosted, deployed string) {
	if h := e.toolScript(pid, image, false, ct); h != nil && h.Path != "" {
		return h.Path, e.hostCmd(h), h, ""
	}
	parents, _ := reportSure(e.ancestors(pid))
	if runtime.GOOS == "linux" && classify.CodeHost(image) {
		operand := classify.CopyScript(image, e.Ops.CommandLine(pid))
		if strings.HasPrefix(operand, "/app/") {
			resolved, owner := classify.FlatpakBackupStarter(pid, image, ct, operand, parents)
			if resolved != "" {
				return owner.Image, e.ancestorCmd(owner), nil, resolved
			}
			if len(parents) > 0 && (parents[0].Image == "/usr/bin/bwrap" || parents[0].Image == "/usr/bin/flatpak") {
				return "", "", nil, ""
			}
		}
	}
	if len(parents) > 0 && parents[0].Image != "" {
		return parents[0].Image, e.ancestorCmd(parents[0]), nil, ""
	}
	return "", "", nil, ""
}

// hostCmd is the command line the program running a tool's script was
// started with ("" not known).
func (e *Engine) hostCmd(h *alerts.Hosted) string {
	if h.ByCmd != "" {
		return procinfo.RedactLine(h.ByCmd)
	}
	return e.runningCmd(h.ByPID, h.ByStart)
}

func (e *Engine) ancestorCmd(a procinfo.Ancestor) string {
	if a.Exited {
		return procinfo.RedactLine(a.CmdLine) // (kept by ABA's record for a scheduled task's program; "" for others)
	}
	if c := e.runningCmd(a.PID, a.CreateTime); c != "" {
		return c
	}
	return procinfo.RedactLine(a.CmdLine)
}

// runningCmd is pid's command line while it's still the process that
// started at ct, passwords taken out ("" not that one, or not known).
func (e *Engine) runningCmd(pid uint32, ct int64) string {
	if pid == 0 || ct == 0 || e.Ops.CreateTime(pid) != ct {
		return ""
	}
	cl := e.Ops.CommandLine(pid)
	if e.Ops.CreateTime(pid) != ct {
		return ""
	}
	return procinfo.RedactLine(cl)
}

// starterOf is classify's StarterOf: what started the copy tool pid
// (running image), from what was seen of it, or by looking now.
func (e *Engine) starterOf(pid uint32, image string) string {
	st, _ := e.starterAndCmd(pid, image)
	return st
}

// starterCmdOf is classify's StarterCmdOf: the command line that starter
// was started with.
func (e *Engine) starterCmdOf(pid uint32, image string) string {
	_, cmd := e.starterAndCmd(pid, image)
	return cmd
}

func (e *Engine) starterAndCmd(pid uint32, image string) (string, string) {
	if !e.copyRun(pid, image, 0) && !plainReaderStarter(image) {
		return "", ""
	}
	ct := e.Ops.CreateTime(pid)
	if ct == 0 {
		return "", ""
	}
	if r, ok := e.seenOf(pid, ct); ok {
		return r.starter, r.starterCmd
	}
	if st, cmd, ok := e.seenPlainStarter(pid, ct); ok && plainReaderStarter(image) {
		return st, cmd
	}
	return e.liveStarter(pid, image, ct)
}

// sentHosts is classify's SentHosts for a running process; sentHostsAt
// for pid, the process that started at ct (one that has exited too).
// Where the service has no network record (the tests' Ops), nothing is
// known.
func (e *Engine) sentHosts(pid uint32) ([]string, bool) {
	return e.sentHostsAt(pid, e.Ops.CreateTime(pid))
}

func (e *Engine) sentHostsAt(pid uint32, ct int64) ([]string, bool) {
	s, ok := e.Ops.(interface {
		SentHosts(pid uint32, createTime int64) ([]string, bool)
	})
	if !ok || pid == 0 || ct == 0 {
		return nil, false
	}
	return s.SentHosts(pid, ct)
}

// goneStarter is what started a copy tool that had finished before ABA
// saw it (pid, started at ct): the script behind it, while the shell
// running that script still runs (a backup script runs one copy after
// another), else what ABA's record of process starts says started it.
func (e *Engine) goneStarter(pid uint32, image string, ct int64) (path, cmd string) {
	if ct == 0 || !e.copyRun(pid, image, ct) && !plainReaderStarter(image) {
		return "", ""
	}
	if st, cmd, ok := e.seenPlainStarter(pid, ct); ok && plainReaderStarter(image) {
		return st, cmd
	}
	if h := e.toolScript(pid, image, true, ct); h != nil && h.Path != "" {
		return h.Path, e.hostCmd(h)
	}
	for _, a := range e.exitedAncestors(pid, ct) {
		if procinfo.ReportOnly(a) {
			break // (only the record's start reports say so: no backup it would vouch for)
		}
		return a.Image, e.ancestorCmd(a)
	}
	return "", ""
}

// seenScript is the script a copy tool that has finished ran for, as ABA
// saw it while it ran (pid, started at ct): what the reason about it names
// (StarterOf takes the same record), so the alert's program is that script
// too, as when ABA finds it at the alert (R5 step 4: the script changed,
// both finished before ABA looked). nil: none seen.
func (e *Engine) seenScript(pid uint32, ct int64) *alerts.Hosted {
	r, ok := e.seenOf(pid, ct)
	if !ok || r.script == nil {
		return nil
	}
	h := *r.script
	return &h
}

// copyRun reports whether pid (running image, started at ct; 0: now) is a
// copy tool at work: one itself (rsync, robocopy, borg), or a copy tool
// that is a script run by its runtime (python3 running /usr/bin/borg:
// Fedora's borg, Homebrew's, a --user install; classify.CopyScript), told
// by its command line as it ran, or as ABA's record kept it.
func (e *Engine) copyRun(pid uint32, image string, ct int64) bool {
	if classify.CopyTool(image) {
		return true
	}
	if pid == 0 || !classify.ScriptHost(image) {
		return false
	}
	cmd := ""
	if live := e.Ops.CreateTime(pid); live != 0 && (ct == 0 || live == ct) {
		cmd = e.Ops.CommandLine(pid)
	} else if ct != 0 {
		cmd = e.recordedCmd(pid, ct)
	}
	return classify.CopyScript(image, cmd) != ""
}

// plainReaderStarter: image is a plain reader (classify.FixedArgs: cat,
// head, grep) whose starter a rule may pin, on Linux (see engine.go, where
// the alert keeps it).
func plainReaderStarter(image string) bool {
	return runtime.GOOS == "linux" && classify.FixedArgs(image) && !classify.CopyTool(image)
}

// clsCmd is cls's command line for pid ("" when it can't say).
func clsCmd(cls *classify.Classifier, pid uint32) string {
	if cls == nil || cls.CommandLine == nil {
		return ""
	}
	return cls.CommandLine(pid)
}

// frozenBackupHosts pins only positive observations for a backup paused in
// the middle of a run. No connection yet does not mean a local-only backup.
func (e *Engine) frozenBackupHosts(p *alerts.Process) []string {
	if p.SentKnown || p.Exited || p.PID == 0 || p.CreateTime <= 0 || !(classify.CopyTool(p.Image) || classify.CopyScript(p.Image, p.CommandLine) != "") {
		return nil
	}
	if e.Ops.CreateTime(p.PID) != p.CreateTime {
		return nil
	}
	hosts, known := e.sentHostsAt(p.PID, p.CreateTime)
	if !known || len(hosts) == 0 || e.Ops.CreateTime(p.PID) != p.CreateTime {
		return nil
	}
	return append([]string(nil), hosts...)
}

// verifiedDest is where one run of a copy tool was sending, verified while
// it ran (destNow), for its command then. A read judged after it has ended
// can't look again, and is that same run's.
type verifiedDest struct {
	ct   int64
	cmd  string
	dest config.BackupDest
	at   time.Time
}

type verifiedDests struct {
	mu sync.Mutex
	m  map[uint32]verifiedDest
}

// noteDest keeps where the run of pid started at ct was sending, verified
// while it ran with command cmd.
func (e *Engine) noteDest(pid uint32, ct int64, cmd string, d config.BackupDest) {
	now := time.Now()
	e.destV.mu.Lock()
	defer e.destV.mu.Unlock()
	if e.destV.m == nil {
		e.destV.m = map[uint32]verifiedDest{}
	}
	for p, v := range e.destV.m {
		if now.Sub(v.at) > seenKeep {
			delete(e.destV.m, p)
		}
	}
	e.destV.m[pid] = verifiedDest{ct: ct, cmd: cmd, dest: d, at: now}
}

// destOf is where the run of pid started at ct was verified sending, for
// command cmd.
func (e *Engine) destOf(pid uint32, ct int64, cmd string) (config.BackupDest, bool) {
	e.destV.mu.Lock()
	defer e.destV.mu.Unlock()
	v, ok := e.destV.m[pid]
	if !ok || ct == 0 || v.ct != ct || cmd == "" || v.cmd != cmd {
		return config.BackupDest{}, false
	}
	return v.dest, true
}
