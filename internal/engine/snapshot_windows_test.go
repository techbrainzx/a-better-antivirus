package engine

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/wintest"
)

// Issue #81: on a work or school PC, Chrome's first start after a version
// update backs up every "Profile N" folder into User Data\Snapshots\<old
// version>, the fake profile too (chrome/browser/downgrade/snapshot_manager.cc).

var baitWritten = time.Date(2026, 6, 30, 16, 19, 34, 0, time.UTC) // ABA backdates its baits

// plantBait writes the fake profile's file at path as ABA left it.
func plantBait(t *testing.T, path string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, []byte(strings.Repeat("SQLite format 3\x00", 64)), 0o644); err != nil {
		t.Fatal(err)
	}
	os.Chtimes(path, baitWritten, baitWritten)
}

// snapshotOf makes Chrome's snapshot copy of bait (as Windows' CopyFile
// does: same bytes, same time of last write, created now) under version,
// and returns its path.
func snapshotOf(t *testing.T, bait, version string) string {
	t.Helper()
	wintest.NeedsWindows(t, "file creation times (Wine keeps none of its own: it shows the time of last write)")
	ud := filepath.Dir(filepath.Dir(bait))
	rel, _ := filepath.Rel(ud, bait)
	c := filepath.Join(ud, "Snapshots", version, rel)
	os.MkdirAll(filepath.Dir(c), 0o755)
	b, _ := os.ReadFile(bait)
	if err := os.WriteFile(c, b, 0o644); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(bait)
	os.Chtimes(c, fi.ModTime(), fi.ModTime())
	return c
}

// setCreated gives the file or folder at path another creation time.
func setCreated(t *testing.T, path string, at time.Time) {
	t.Helper()
	wintest.NeedsWindows(t, "file creation times (Wine keeps none of its own: it shows the time of last write)")
	p, _ := windows.UTF16PtrFromString(path)
	h, err := windows.CreateFile(p, windows.FILE_WRITE_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	ft := windows.NsecToFiletime(at.UnixNano())
	if err := windows.SetFileTime(h, &ft, nil, nil); err != nil {
		t.Fatal(err)
	}
}

// logged records the engine's log lines.
func logged(f *fakeOps) func() string {
	var mu sync.Mutex
	var lines []string
	f.logf = func(format string, a ...any) {
		mu.Lock()
		lines = append(lines, fmt.Sprintf(format, a...))
		mu.Unlock()
	}
	return func() string {
		mu.Lock()
		defer mu.Unlock()
		return strings.Join(lines, "\n")
	}
}

// updatedChrome is the Chrome you're using, started by Explorer two seconds
// ago: its first start after an update. mods change the instance.
func updatedChrome(t *testing.T, mods ...func(b *procinfo.BrowserInstance)) (*Engine, *fakeOps, string) {
	t.Helper()
	e, f, bait, _ := browserUser(t, "balanced", 4410, explorerExe, func(b *procinfo.BrowserInstance) {
		b.MainCreate = filetimeOf(time.Now().Add(-2 * time.Second))
		for _, m := range mods {
			m(b)
		}
	})
	f.visible[1000] = true
	e.snapWait = 0
	plantBait(t, bait)
	return e, f, bait
}

func filetimeOf(t time.Time) int64 { return t.UnixNano()/100 + 116444736000000000 }

// The case in the issue: the Chrome you're using, started by Explorer, reads
// the fake profile's Login Data and Web Data on its first start after an
// update, copying them into its snapshot. No alert, no internet cut.
func TestChromesUpdateSnapshotIsNoAlert(t *testing.T) {
	e, f, bait := updatedChrome(t)
	log := logged(f)
	web := filepath.Join(filepath.Dir(bait), "Web Data")
	plantBait(t, web)
	snapshotOf(t, bait, "158.0.8127.89")
	snapshotOf(t, web, "158.0.8127.89")
	e.HandleAccess(ev(1000, chromeExe, bait, 1))
	e.HandleAccess(ev(1000, chromeExe, web, 1))
	if len(f.saved) != 0 || len(f.blocked) != 0 || len(f.suspended) != 0 || len(f.desktop) != 0 {
		t.Fatalf("Chrome's own update snapshot: alerts %v blocked %v suspended %v popups %v", f.saved, f.blocked, f.suspended, f.desktop)
	}
	if l := log(); !strings.Contains(l, `Snapshots\158.0.8127.89\Profile 23\Login Data`) || !strings.Contains(l, "first start after a version update") {
		t.Fatalf("ABA's log should say why it let that read go:\n%s", l)
	}
}

// Chrome started at sign-in to run in the background (no window): the same
// snapshot, and the same answer. (Without it, that Chrome would be frozen
// whole: a browser with no window going through a fake profile.)
func TestSnapshotByABackgroundChrome(t *testing.T) {
	e, f, bait := updatedChrome(t, func(b *procinfo.BrowserInstance) {
		b.Flags = []string{"--no-startup-window (started without a window)"}
	})
	f.visible[1000] = false
	snapshotOf(t, bait, "158.0.8127.89")
	e.HandleAccess(ev(1000, chromeExe, bait, 1))
	if len(f.saved) != 0 || len(f.suspended) != 0 {
		t.Fatalf("alerts %v suspended %v", f.saved, f.suspended)
	}
}

// One copy explains one read: code inside Chrome reading the fake profile
// while Chrome takes its snapshot is a second read, and that's the alert.
func TestSnapshotCopyExplainsOneRead(t *testing.T) {
	e, f, bait := updatedChrome(t)
	snapshotOf(t, bait, "158.0.8127.89")
	e.HandleAccess(ev(1000, chromeExe, bait, 1))
	if len(f.saved) != 0 {
		t.Fatalf("the snapshot's own read: %v", f.saved)
	}
	e.HandleAccess(ev(1000, chromeExe, bait, 1))
	a := only(f)
	if a == nil || a.Tier != config.TierCritical || !a.Verdict.KeepRunning || len(f.blocked) != 1 {
		t.Fatalf("a second read of the same file: %+v blocked %v", a, f.blocked)
	}
}

// What doesn't look like the browser's snapshot is an alert as before. Each
// case changes one thing about the issue's case (a fresh Chrome started by
// Explorer, its main process reading, a matching fresh copy).
func TestNotASnapshotStillAlerts(t *testing.T) {
	withCopy := func(t *testing.T, bait string) string { snapshotOf(t, bait, "158.0.8127.89"); return bait }
	cases := []struct {
		name string
		mod  func(t *testing.T, bait string) string // returns the path to read
		inst func(b *procinfo.BrowserInstance)
		pid  uint32
	}{
		{name: "no snapshot", mod: func(t *testing.T, bait string) string { return bait }},
		{name: "a file the snapshot never copies", mod: func(t *testing.T, bait string) string {
			c := cookiesOf(bait)
			plantBait(t, c)
			snapshotOf(t, c, "158.0.8127.89") // even if something put one there
			return c
		}},
		{name: "an old copy", mod: func(t *testing.T, bait string) string {
			setCreated(t, snapshotOf(t, bait, "158.0.8127.89"), time.Now().Add(-time.Hour))
			return bait
		}},
		{name: "another size", mod: func(t *testing.T, bait string) string {
			c := snapshotOf(t, bait, "158.0.8127.89")
			os.WriteFile(c, []byte("other"), 0o644)
			os.Chtimes(c, baitWritten, baitWritten)
			return bait
		}},
		{name: "another time of last write", mod: func(t *testing.T, bait string) string {
			c := snapshotOf(t, bait, "158.0.8127.89")
			os.Chtimes(c, time.Now(), time.Now())
			return bait
		}},
		{name: "not a version's folder", mod: func(t *testing.T, bait string) string {
			snapshotOf(t, bait, "loot")
			return bait
		}},
		{name: "an old snapshot folder", mod: func(t *testing.T, bait string) string {
			c := snapshotOf(t, bait, "158.0.8127.89")
			setCreated(t, filepath.Dir(filepath.Dir(c)), time.Now().Add(-time.Hour))
			return bait
		}},
		{name: "a hard link to the bait", mod: func(t *testing.T, bait string) string {
			c := snapshotOf(t, bait, "158.0.8127.89")
			os.Remove(c)
			if err := os.Link(bait, c); err != nil {
				t.Skip(err)
			}
			return bait
		}},
		{name: "the fake folder in the snapshot is a junction", mod: func(t *testing.T, bait string) string {
			c := snapshotOf(t, bait, "158.0.8127.89")
			elsewhere := filepath.Join(t.TempDir(), "x")
			if err := os.Rename(filepath.Dir(c), elsewhere); err != nil {
				t.Fatal(err)
			}
			wintest.NeedsWindows(t, "junctions (mklink /J)")
			if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Dir(c), elsewhere).CombinedOutput(); err != nil {
				t.Fatalf("mklink: %v %s", err, out)
			}
			return bait
		}},
		{name: "the version folder is a junction", mod: func(t *testing.T, bait string) string {
			c := snapshotOf(t, bait, "158.0.8127.89")
			v := filepath.Dir(filepath.Dir(c))
			elsewhere := filepath.Join(t.TempDir(), "v")
			if err := os.Rename(v, elsewhere); err != nil {
				t.Fatal(err)
			}
			wintest.NeedsWindows(t, "junctions (mklink /J)")
			if out, err := exec.Command("cmd", "/c", "mklink", "/J", v, elsewhere).CombinedOutput(); err != nil {
				t.Fatalf("mklink: %v %s", err, out)
			}
			return bait
		}},
		// M1: only the browser's main process takes the snapshot, at its start.
		{name: "read by one of Chrome's other processes", mod: withCopy, pid: 1001},
		{name: "a Chrome that has been open for an hour", mod: withCopy, inst: func(b *procinfo.BrowserInstance) {
			b.MainCreate = filetimeOf(time.Now().Add(-time.Hour))
		}},
		// M2: driven by another program.
		{name: "--headless", mod: withCopy, inst: func(b *procinfo.BrowserInstance) { b.Flags = []string{"--headless (no window at all)"} }},
		{name: "--remote-debugging-port", mod: withCopy, inst: func(b *procinfo.BrowserInstance) {
			b.Flags = []string{"--remote-debugging-port=9222 (lets another program drive it and read its data)"}
		}},
		{name: "--no-startup-window with remote debugging", mod: withCopy, inst: func(b *procinfo.BrowserInstance) {
			b.Flags = []string{"--no-startup-window (started without a window)", "--remote-debugging-pipe (lets another program drive it and read its data)"}
		}},
		{name: "Chrome created suspended", mod: withCopy, inst: suspended},
		{name: "Chrome started hidden", mod: withCopy, inst: func(b *procinfo.BrowserInstance) { b.Hidden = []string{"it was told to keep its window hidden"} }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var mods []func(b *procinfo.BrowserInstance)
			if c.inst != nil {
				mods = append(mods, c.inst)
			}
			e, f, bait := updatedChrome(t, mods...)
			path := c.mod(t, bait)
			pid := uint32(1000)
			if c.pid != 0 {
				pid = c.pid
			}
			e.HandleAccess(ev(pid, chromeExe, path, 1))
			if a := only(f); a == nil || a.Tier != config.TierCritical || !a.Verdict.Host {
				t.Fatalf("%s: %+v", c.name, a)
			}
		})
	}
}

// The copy may only be made a moment after word of the read comes (macOS
// tells ABA of the open itself): while a snapshot is being taken (its folder
// is there, new), ABA waits for it a little.
func TestSnapshotCopyMadeJustAfter(t *testing.T) {
	wintest.NeedsWindows(t, "file creation times (Wine keeps none of its own: it shows the time of last write)")
	e, f, bait := updatedChrome(t)
	e.snapWait = snapshotWait
	os.MkdirAll(filepath.Join(filepath.Dir(filepath.Dir(bait)), "Snapshots", "158.0.8127.89", "Profile 23"), 0o755)
	go func() {
		time.Sleep(400 * time.Millisecond)
		snapshotOf(t, bait, "158.0.8127.89")
	}()
	e.HandleAccess(ev(1000, chromeExe, bait, 1))
	if len(f.saved) != 0 {
		t.Fatalf("alerts %v", f.saved)
	}
}

// A fresh snapshot folder whose copy never comes (made by whoever, to slow
// ABA down): ABA waits snapshotWait at most, then alerts.
func TestSnapshotThatNeverComes(t *testing.T) {
	e, f, bait := updatedChrome(t)
	e.snapWait = snapshotWait
	os.MkdirAll(filepath.Join(filepath.Dir(filepath.Dir(bait)), "Snapshots", "158.0.8127.89", "Profile 23"), 0o755)
	t0 := time.Now()
	e.HandleAccess(ev(1000, chromeExe, bait, 1))
	if a := only(f); a == nil || a.Tier != config.TierCritical {
		t.Fatalf("alert: %+v", a)
	}
	if d := time.Since(t0); d > snapshotWait+time.Second {
		t.Fatalf("took %v (most it may wait: %v)", d, snapshotWait)
	}
}

// Code inside a long-open Chrome, with a fresh snapshot folder planted to
// buy time: no waiting at all (the reader is ruled out first).
func TestNoWaitForAReaderThatCantBeTheSnapshot(t *testing.T) {
	for name, mod := range map[string]func(b *procinfo.BrowserInstance){
		"open for an hour":      func(b *procinfo.BrowserInstance) { b.MainCreate = filetimeOf(time.Now().Add(-time.Hour)) },
		"a child process reads": nil,
	} {
		t.Run(name, func(t *testing.T) {
			var mods []func(b *procinfo.BrowserInstance)
			pid := uint32(1001)
			if mod != nil {
				mods, pid = append(mods, mod), 1000
			}
			e, f, bait := updatedChrome(t, mods...)
			e.snapWait = snapshotWait
			os.MkdirAll(filepath.Join(filepath.Dir(filepath.Dir(bait)), "Snapshots", "1.0.0.0", "Profile 23"), 0o755)
			t0 := time.Now()
			e.HandleAccess(ev(pid, chromeExe, bait, 1))
			if a := only(f); a == nil || a.Tier != config.TierCritical {
				t.Fatalf("alert: %+v", a)
			}
			if d := time.Since(t0); d > time.Second {
				t.Fatalf("waited %v", d)
			}
		})
	}
}

// With no snapshot being taken, nothing is waited for: the alert about
// code inside the browser comes as soon as it did before.
func TestNoSnapshotNoWait(t *testing.T) {
	wintest.NeedsWindows(t, "file creation times (Wine keeps none of its own: it shows the time of last write)")
	e, f, bait := updatedChrome(t)
	e.snapWait = snapshotWait
	old := filepath.Join(filepath.Dir(filepath.Dir(bait)), "Snapshots", "157.0.8103.81")
	os.MkdirAll(old, 0o755)
	setCreated(t, old, time.Now().Add(-24*time.Hour)) // last month's snapshot
	t0 := time.Now()
	e.HandleAccess(ev(1000, chromeExe, bait, 1))
	if a := only(f); a == nil || a.Tier != config.TierCritical {
		t.Fatalf("alert: %+v", a)
	}
	if d := time.Since(t0); d > time.Second {
		t.Fatalf("waited %v for a snapshot nobody is taking", d)
	}
}

// M3: a Snapshots folder filled with fresh "version" folders (a few thousand
// here; past baits.MaxSnapshotFolders ABA doesn't look at all) costs no time,
// and the read is an alert.
func TestSnapshotsFolderFilledUp(t *testing.T) {
	e, f, bait := updatedChrome(t)
	e.snapWait = snapshotWait
	snaps := filepath.Join(filepath.Dir(filepath.Dir(bait)), "Snapshots")
	for i := 0; i < 3000; i++ {
		os.MkdirAll(filepath.Join(snaps, "1.0.0."+strconv.Itoa(i), "Profile 23"), 0o755)
	}
	snapshotOf(t, bait, "158.0.8127.89") // even with a real copy among them
	t0 := time.Now()
	e.HandleAccess(ev(1000, chromeExe, bait, 1))
	if a := only(f); a == nil || a.Tier != config.TierCritical {
		t.Fatalf("alert: %+v", a)
	}
	if d := time.Since(t0); d > time.Second {
		t.Fatalf("took %v", d)
	}
}

// Marks of used copies are let go by age, not all at once at a count.
func TestUsedSnapshotMarksAge(t *testing.T) {
	e, _ := setup("balanced")
	for i := 0; i < 3000; i++ {
		if !e.useSnapshot(strconv.Itoa(i)) {
			t.Fatal("a new copy")
		}
	}
	if e.useSnapshot("7") {
		t.Fatal("a copy used again after many others")
	}
	e.mu.Lock()
	e.snapUsed["7"] = time.Now().Add(-time.Hour)
	e.mu.Unlock()
	if !e.useSnapshot("7") || e.useSnapshot("8") {
		t.Fatal("an hour-old mark should be let go, a fresh one kept")
	}
}
