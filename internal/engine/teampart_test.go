package engine

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// teamOps records what's frozen with a catch (SuspendMore).
type teamOps struct {
	*quitOps
	mu   sync.Mutex
	more []uint32
	env  map[uint32][]string // (its environment; none: a few ordinary values)
	hide map[uint32]bool     // (its environment can't be read)
	// limited: ABA can't look into every program here (SetEnvironLimited)
	limited bool
	put     map[uint32]bool // (code put into it from outside)
}

func (t *teamOps) CodePutIn(pid uint32, _ string) (string, bool) {
	if t.put[pid] {
		return "code put in", true
	}
	return "", false
}

func (t *teamOps) SuspendMore(root uint32, already []uint32) []uint32 {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.more = append(t.more, root)
	return []uint32{root}
}

// splitSweep runs a stealer's sweep split over programs while the
// browser (pid 8820) reads the Desktop-like password list first; how the
// browser came to run is set by setup. It returns what was frozen.
func splitSweep(t *testing.T, setup func(q *quitOps, person uint32, ct func(uint32) int64)) (all []uint32, person, stealer, helperPID uint32) {
	t.Helper()
	return splitSweepWith(t, &teamOps{}, setup)
}

// splitSweepWith is splitSweep with o's environments and code put in.
func splitSweepWith(t *testing.T, o *teamOps, setup func(q *quitOps, person uint32, ct func(uint32) int64)) (all []uint32, person, stealer, helperPID uint32) {
	t.Helper()
	e, q, own, docs := quitEngine(t)
	o.quitOps = q
	e.Ops = o
	exe := func(name string) string {
		p := filepath.Join(t.TempDir(), name)
		if runtime.GOOS == "windows" {
			p += ".exe"
		}
		if err := os.WriteFile(p, []byte(name), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	helper := exe("helper")
	// The browser, where it's installed, genuinely signed.
	browser, maker := "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "Developer ID Application: Google LLC (EQHXZ8M8AV)"
	switch runtime.GOOS {
	case "windows":
		browser, maker = `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`, "Microsoft Corporation"
	case "linux":
		browser, maker = "/usr/lib/firefox/firefox", ""
	}
	q.sigs[browser] = provenance.Result{Signed: true, Valid: true, Signer: maker}
	q.sigs[helper] = provenance.Result{Signed: true, Valid: true, Signer: "Some Tool Maker"}
	q.parents = map[uint32][]procinfo.Ancestor{}
	q.cmds = map[uint32]string{}
	q.created = map[uint32]int64{}
	starter := procinfo.Ancestor{PID: 500, Image: own, CreateTime: q.CreateTime(500)}
	q.images[500] = own
	person, stealer, helperPID = 8820, 7001, 7002
	q.images[person], q.images[stealer], q.images[helperPID] = browser, own, helper
	q.parents[stealer] = []procinfo.Ancestor{starter}
	q.parents[helperPID] = []procinfo.Ancestor{starter}
	setup(q, person, q.CreateTime)

	e.mu.Lock()
	cfg, st := e.cfg, config.NewState()
	e.mu.Unlock()
	dir := filepath.Dir(docs)
	baits := []string{docs}
	st.Baits["documents-passwords"] = &config.BaitState{ID: "documents-passwords", Name: "password list in Documents", Files: []config.BaitFile{{Path: docs, Audit: true}}}
	for _, id := range []string{"filezilla", "discord", "backup-codes"} {
		b := filepath.Join(dir, id+".txt")
		baits = append(baits, b)
		st.Baits[id] = &config.BaitState{ID: id, Name: id, Files: []config.BaitFile{{Path: b, Audit: true}}}
	}
	e.Configure(cfg, st)
	e.mu.Lock()
	e.SetEnvironLimited(o.limited)
	e.classifier.Environ = func(p uint32) []string {
		if o.hide[p] {
			return nil
		}
		if env, ok := o.env[p]; ok {
			return env
		}
		return []string{"HOME=/home/bob", "LANG=en_US.UTF-8"}
	}
	e.mu.Unlock()

	read(e, person, browser, baits[0])
	for _, a := range byID(q) {
		if a.Process != nil && a.Process.PID == person && a.Tier == config.TierCritical {
			// (The stand-in for an installed browser isn't one here: no
			// such file in this test system. The rule is the same code on
			// every system; macOS and Windows run it.)
			t.Skipf("the stand-in browser is caught by itself on this system: %v", a.Verdict.Reasons)
		}
	}
	read(e, helperPID, helper, baits[1])
	read(e, stealer, own, baits[2])
	read(e, helperPID, helper, baits[3])
	o.mu.Lock()
	all = append(all, o.more...)
	o.mu.Unlock()
	q.mu.Lock()
	all = append(all, q.suspended...)
	q.mu.Unlock()
	if !slices.Contains(all, helperPID) || !slices.Contains(all, stealer) {
		t.Errorf("the stealer and its helper weren't both frozen: %v", all)
	}
	return all, person, stealer, helperPID
}

// openLongBefore: the person's browser started long before the stealer
// (7001), on this system's real clock (this test's own start).
func openLongBefore(t *testing.T, q *quitOps, person uint32) {
	t.Helper()
	long, err := procinfo.CreateTime(uint32(os.Getpid()))
	if err != nil || long == 0 {
		t.Skipf("no start time for this process: %v", err)
	}
	q.created[person], q.created[7001] = long, long+1
}

// systemStarter is the system's own program that starts apps for others.
func systemStarter() string {
	switch runtime.GOOS {
	case "windows":
		return `C:\Windows\System32\svchost.exe`
	case "linux":
		return "/usr/lib/systemd/systemd"
	}
	return "/sbin/launchd"
}

// N1 (PC test 2026-12-14): a stealer's sweep split over programs was caught,
// and the person's own browser, open long before, which had opened the
// password list a moment before (nothing to do with the stealer), was
// frozen with it; ending the catch ended all its windows. Only what belongs
// to the catch goes with it: the browser is left running.
func TestSplitSweepLeavesThePersonsBrowser(t *testing.T) {
	all, person, _, _ := splitSweep(t, func(q *quitOps, person uint32, _ func(uint32) int64) {
		openLongBefore(t, q, person)
	})
	if slices.Contains(all, person) {
		t.Errorf("the person's browser was frozen with the catch: %v", all)
	}
}

// A signed app started by the system for someone, after the caught
// program started, that reads a bait quietly is part of the catch.
func TestSplitSweepFreezesAnAppStartedAfterIt(t *testing.T) {
	all, person, _, _ := splitSweep(t, func(q *quitOps, person uint32, ct func(uint32) int64) {
		q.created[person] = ct(7001) + 1
		q.parents[person] = []procinfo.Ancestor{{PID: 1, Image: systemStarter(), CreateTime: 1}}
	})
	if !slices.Contains(all, person) {
		t.Errorf("an app started after the caught program was left running: %v", all)
	}
}

// A browser open from before, but started with a switch that lets another
// program drive it, is part of the catch.
func TestSplitSweepFreezesADrivenBrowser(t *testing.T) {
	all, person, _, _ := splitSweep(t, func(q *quitOps, person uint32, _ func(uint32) int64) {
		openLongBefore(t, q, person)
		q.cmds[person] = "browser --remote-debugging-port=9222"
	})
	if !slices.Contains(all, person) {
		t.Errorf("a browser started to be driven was left running: %v", all)
	}
}

// The person's browser or editor, open from before, that another program
// drives without a start switch is part of the catch: code put into it,
// remote control turned on through its environment, an editor's built-in
// debugger on its command line.
func TestSplitSweepFreezesAnAppDrivenWithoutASwitch(t *testing.T) {
	for _, c := range []struct {
		name string
		o    *teamOps
		cmd  string
	}{
		{"code put in", &teamOps{put: map[uint32]bool{8820: true}}, ""},
		{"remote control in its environment", &teamOps{env: map[uint32][]string{8820: {"HOME=/x", "MOZ_MARIONETTE=1"}}}, ""},
		{"remote control there at all", &teamOps{env: map[uint32][]string{8820: {"MOZ_MARIONETTE=0"}}}, ""},
		{"remote control there, empty", &teamOps{env: map[uint32][]string{8820: {"MOZ_MARIONETTE="}}}, ""},
		{"automation", &teamOps{env: map[uint32][]string{8820: {"MOZ_AUTOMATION=1"}}}, ""},
		{"code put in at its start", &teamOps{env: map[uint32][]string{8820: {"DYLD_INSERT_LIBRARIES=/tmp/x.dylib"}}}, ""},
		{"run as plain Node", &teamOps{env: map[uint32][]string{8820: {"ELECTRON_RUN_AS_NODE=1"}}}, ""},
		{"run as plain Node, set to 0", &teamOps{env: map[uint32][]string{8820: {"ELECTRON_RUN_AS_NODE=0"}}}, ""},
		{"debugger in its environment", &teamOps{env: map[uint32][]string{8820: {"NODE_OPTIONS=--max-old-space-size=4096 --inspect=9229"}}}, ""},
		{"debugger on its command line", &teamOps{}, "browser --inspect-brk=9229"},
	} {
		t.Run(c.name, func(t *testing.T) {
			all, person, _, _ := splitSweepWith(t, c.o, func(q *quitOps, person uint32, _ func(uint32) int64) {
				openLongBefore(t, q, person)
				if c.cmd != "" {
					q.cmds[person] = c.cmd
				}
			})
			if !slices.Contains(all, person) {
				t.Errorf("a driven app was left running: %v", all)
			}
		})
	}
	// Honest values of the same names leave it running.
	all, person, _, _ := splitSweepWith(t, &teamOps{env: map[uint32][]string{8820: {"MOZ_REMOTE_ALLOW_SYSTEM_ACCESS=0", "MOZ_AUTOMATION=0", "DYLD_INSERT_LIBRARIES=", "NODE_OPTIONS=--max-old-space-size=4096"}}}, func(q *quitOps, person uint32, _ func(uint32) int64) {
		openLongBefore(t, q, person)
		q.cmds[person] = "browser --inspect-port=9229"
	})
	if slices.Contains(all, person) {
		t.Errorf("the person's browser was frozen with the catch: %v", all)
	}
}

// Edge's startup boost and Chrome running in the background after you sign
// in start the browser with no window: the person's own browser, running
// from before the catch, is left running. With a switch that drives it,
// with or without a window, it goes with the catch.
func TestSplitSweepNoWindowIsNotDriven(t *testing.T) {
	for _, c := range []struct {
		cmd    string
		frozen bool
	}{
		{`"msedge.exe" --no-startup-window --win-session-start /prefetch:5`, false},
		{`"chrome.exe" --no-startup-window /prefetch:5`, false},
		{`"msedge.exe" --remote-debugging-port=9222`, true},
		{`"chrome.exe" /remote-debugging-port=9222`, true},
		{`"msedge.exe" --no-startup-window --win-session-start --remote-debugging-port=9222`, true},
		{`"chrome.exe" --no-startup-window --enable-automation`, true},
		{`"chrome.exe" --no-startup-window --load-extension=C:\x`, true},
		{`"chrome.exe" --no-startup-window --headless`, true},
	} {
		t.Run(c.cmd, func(t *testing.T) {
			all, person, _, _ := splitSweep(t, func(q *quitOps, person uint32, _ func(uint32) int64) {
				openLongBefore(t, q, person)
				q.cmds[person] = c.cmd
			})
			if got := slices.Contains(all, person); got != c.frozen {
				t.Errorf("frozen %v, want %v: %v", got, c.frozen, all)
			}
		})
	}
}

// An editor's own language helper runs as plain Node, started by the
// editor itself from its own install: left running. The same started by
// anything else goes with the catch.
func TestSplitSweepAnEditorsOwnHelper(t *testing.T) {
	for _, c := range []struct {
		name    string
		starter func(browser string) string
		frozen  bool
	}{
		{"started by its own app", func(b string) string { return b }, false},
		{"started by another program", func(string) string { return filepath.Join(t.TempDir(), "loader") }, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := &teamOps{env: map[uint32][]string{8820: {"ELECTRON_RUN_AS_NODE=1", "ELECTRON_NO_ASAR=1"}}}
			all, person, _, _ := splitSweepWith(t, o, func(q *quitOps, person uint32, _ func(uint32) int64) {
				openLongBefore(t, q, person)
				st := c.starter(q.images[person])
				q.images[8000], q.created[8000] = st, q.created[person]-1
				q.parents[person] = []procinfo.Ancestor{{PID: 8000, Image: st, CreateTime: q.created[8000]}}
			})
			if got := slices.Contains(all, person); got != c.frozen {
				t.Errorf("frozen %v, want %v: %v", got, c.frozen, all)
			}
		})
	}
	// Helpers inside a macOS app count as the app's own.
	if !sameInstall("/Applications/Visual Studio Code.app/Contents/MacOS/Electron", "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)") ||
		sameInstall("/Applications/Visual Studio Code.app/Contents/MacOS/Electron", "/Applications/Other.app/Contents/MacOS/Other") ||
		!sameInstall(`C:\Users\bob\AppData\Local\Programs\Microsoft VS Code\Code.exe`, `c:\users\bob\appdata\local\programs\microsoft vs code\Code.exe`) {
		t.Error("sameInstall")
	}
}

// An environment that can't be read is the careful case where ABA reads
// every ordinary program's (Windows, Linux): the app goes with the catch.
// On macOS Apple's own apps don't show theirs: left running.
func TestSplitSweepEnvironmentUnreadable(t *testing.T) {
	all, person, _, _ := splitSweepWith(t, &teamOps{hide: map[uint32]bool{8820: true}}, func(q *quitOps, person uint32, _ func(uint32) int64) {
		openLongBefore(t, q, person)
	})
	if got, want := slices.Contains(all, person), runtime.GOOS != "darwin"; got != want {
		t.Errorf("frozen %v, want %v: %v", got, want, all)
	}
}

// Where ABA can't look into every program (Linux without the power to:
// a container, a locked-down service), an environment it can't read is
// only unknown: the app is left running unless another sign drives it.
func TestSplitSweepEnvironmentUnreadableWithoutThePower(t *testing.T) {
	for _, c := range []struct {
		name   string
		o      *teamOps
		cmd    string
		frozen bool
	}{
		{"nothing else", &teamOps{hide: map[uint32]bool{8820: true}, limited: true}, "", false},
		{"a driving switch", &teamOps{hide: map[uint32]bool{8820: true}, limited: true}, "browser --remote-debugging-port=9222", true},
		{"code put in", &teamOps{hide: map[uint32]bool{8820: true}, put: map[uint32]bool{8820: true}, limited: true}, "", true},
		{"a driving environment", &teamOps{env: map[uint32][]string{8820: {"MOZ_MARIONETTE=1"}}, limited: true}, "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			all, person, _, _ := splitSweepWith(t, c.o, func(q *quitOps, person uint32, _ func(uint32) int64) {
				openLongBefore(t, q, person)
				if c.cmd != "" {
					q.cmds[person] = c.cmd
				}
			})
			if got := slices.Contains(all, person); got != c.frozen {
				t.Errorf("frozen %v, want %v: %v", got, c.frozen, all)
			}
		})
	}
}

// ELECTRON_RUN_AS_NODE empty: plain Node on Windows (there at all), not on
// macOS and Linux (only a value counts), as Electron's own start reads it.
func TestSplitSweepElectronRunAsNodeEmpty(t *testing.T) {
	all, person, _, _ := splitSweepWith(t, &teamOps{env: map[uint32][]string{8820: {"ELECTRON_RUN_AS_NODE="}}}, func(q *quitOps, person uint32, _ func(uint32) int64) {
		openLongBefore(t, q, person)
	})
	if got, want := slices.Contains(all, person), runtime.GOOS == "windows"; got != want {
		t.Errorf("frozen %v, want %v: %v", got, want, all)
	}
}
