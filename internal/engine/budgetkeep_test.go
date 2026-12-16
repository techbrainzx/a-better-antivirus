package engine

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Re-check 2: a restart of the service gave every lineage a new look. The
// counts and the allowances are kept on disk (ABA's data folder).
func TestBudgetSurvivesARestart(t *testing.T) {
	file := filepath.Join(t.TempDir(), "budget.json")
	now := time.Now()
	e, ops, cls := budgetEngine()
	if err := e.KeepBudget(file); err != nil {
		t.Fatal(err)
	}
	ops.images[90] = "/bin/cat"
	if got := e.budgetReal(cls, typedAt(20), budgetRead(90, "/bin/cat", bChrome, now), "/bin/cat", appleSig); got != "look" {
		t.Fatalf("first: %q", got)
	}
	e.budget.allowFor("terminal:501", "/usr/bin/rsync", []string{"store:brave"}, now)
	if fi, err := os.Stat(file); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0) {
		t.Fatalf("not kept, or others may read it: %v %v", fi, err)
	}

	e2, ops2, cls2 := budgetEngine() // (the service restarted)
	if err := e2.KeepBudget(file); err != nil {
		t.Fatal(err)
	}
	ops2.images[91] = "/bin/cat"
	if got := e2.budgetReal(cls2, typedAt(20), budgetRead(91, "/bin/cat", bFirefox, now.Add(2*time.Minute)), "/bin/cat", appleSig); got == "" || got == "look" {
		t.Fatalf("after a restart the second store got a new look: %q", got)
	}
	if !e2.budget.allowedLocked("terminal:501", "/usr/bin/rsync", "store:brave", now.Add(time.Hour)) {
		t.Fatal("after a restart the click was forgotten")
	}

	// A week later nothing old is read back.
	e3, _, _ := budgetEngine()
	if err := e3.budget.keep(file, now.Add(budgetWeek+time.Hour)); err != nil {
		t.Fatal(err)
	}
	if len(e3.budget.lines) != 0 || len(e3.budget.allow) != 0 {
		t.Fatalf("kept past its week: %v %v", e3.budget.lines, e3.budget.allow)
	}
	// A damaged file is no reason not to count.
	os.WriteFile(file, []byte("{"), 0o600)
	e4, _, _ := budgetEngine()
	if err := e4.KeepBudget(file); err == nil {
		t.Fatal("a damaged file read without a word")
	}
}

// Re-check 2: one store a day, days apart, is still going through your
// stores: the third distinct one in a week is held.
func TestBudgetWeek(t *testing.T) {
	e, ops, cls := budgetEngine()
	ops.images[90] = "/bin/cat"
	now := time.Now()
	read := func(at time.Time, s string) string {
		r := bChrome
		switch s {
		case "brave":
			r = bBrave
		case "firefox":
			r = bFirefox
		}
		return e.budgetReal(cls, typedAt(20), budgetRead(90, "/bin/cat", r, at), "/bin/cat", appleSig)
	}
	if got := read(now, "chrome"); got != "look" {
		t.Fatalf("day 1: %q", got)
	}
	if got := read(now.Add(2*budgetDay), "brave"); got != "look" {
		t.Fatalf("day 3, a second store two days on: %q", got)
	}
	got := read(now.Add(4*budgetDay), "firefox")
	if got == "" || got == "look" || !strings.Contains(got, "this week") {
		t.Fatalf("day 5, a third store in a week: %q", got)
	}
	// Past the week, the old reads count no more.
	if got := read(now.Add(12*budgetDay), "chrome"); got != "look" {
		t.Fatalf("day 13: %q", got)
	}
}

// Re-check 2: a system tool nobody listed, started from a script, took a
// new look as itself each time. It counts with the system's own tools.
func TestBudgetScriptsSystemToolsPool(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("system tools by place: the Unix paths here")
	}
	e, ops, cls := budgetEngine()
	tool := "/usr/bin/id"
	if !cls.SystemBinary(tool) {
		t.Skipf("%s isn't a system tool here", tool)
	}
	ops.images[30] = tool
	ops.parents[30] = []procinfo.Ancestor{{PID: 31, Image: "/bin/sh", CreateTime: 31}}
	if k := e.lineageOf(cls, classify.Verdict{Tier: config.TierWarn}, 30, 30, tool, appleSig, "501").key; k != "system:501" {
		t.Fatalf("a script's system tool counted as itself: %q", k)
	}
}

// Re-check 2: your plain bait files counted as one unit, so a program read
// every folder's on its one look. They count per folder now.
func TestBudgetBaitFilesPerFolder(t *testing.T) {
	e, ops, cls := budgetEngine()
	ops.images[40] = "/bin/cat"
	now := time.Now()
	read := func(id, path string, at time.Time) classify.Verdict {
		return e.budgetBait(cls, typedAt(20), 40, 40, "/bin/cat", appleSig, "501", id, path, at)
	}
	if v := read("desktop-passwords", "/Users/a/Desktop/passwords.txt", now); v.Tier != config.TierWarn {
		t.Fatalf("first: %s", v.Tier)
	}
	if v := read("seed-phrase", "/Users/a/Desktop/seed.txt", now.Add(time.Second)); v.Tier != config.TierWarn {
		t.Fatalf("another file in the same folder: %s %v", v.Tier, v.Reasons)
	}
	v := read("documents-passwords", "/Users/a/Documents/passwords.txt", now.Add(time.Minute))
	if v.Tier != config.TierCritical || v.Budget == nil || !strings.Contains(v.Reasons[0], "in Documents") {
		t.Fatalf("a second folder's: %s %v", v.Tier, v.Reasons)
	}
}

// Re-check 2 (nobody there to click): "Always allow this program for these
// stores" lets that program read those stores from now on, a tool that
// packs or copies too; not another program, not another store.
func TestAlwaysAllowThisProgramForTheseStores(t *testing.T) {
	e, ops, cls := budgetEngine()
	now := time.Now()
	ops.images[90] = "/usr/bin/rsync"
	ops.images[91] = "/usr/bin/tar"
	e.budget.setAlways([]config.BudgetAlways{{Lineage: "terminal:501", Image: "/usr/bin/rsync", Units: []string{"store:chrome", "store:brave"}}})
	for i, st := range []detect.RealStore{bChrome, bBrave} {
		at := now.Add(time.Duration(i) * 30 * budgetDay)
		if got := e.budgetReal(cls, typedAt(20), budgetRead(90, "/usr/bin/rsync", st, at), "/usr/bin/rsync", appleSig); got != "" {
			t.Fatalf("%s, always allowed: %q", st.Name, got)
		}
	}
	if got := e.budgetReal(cls, typedAt(20), budgetRead(90, "/usr/bin/rsync", bFirefox, now), "/usr/bin/rsync", appleSig); got == "" || got == "look" {
		t.Fatalf("another store: %q", got)
	}
	if got := e.budgetReal(cls, typedAt(20), budgetRead(91, "/usr/bin/tar", bChrome, now), "/usr/bin/tar", appleSig); got == "" || got == "look" {
		t.Fatalf("another program: %q", got)
	}
	e.budget.setAlways(nil) // (taken back)
	if got := e.budgetReal(cls, typedAt(20), budgetRead(90, "/usr/bin/rsync", bChrome, now.Add(time.Minute)), "/usr/bin/rsync", appleSig); got == "" {
		t.Fatal("taken back, still allowed")
	}
}

// Re-check 2: the look at a whole browser says what to do if it wasn't
// you; so do a developer key's and another app's.
func TestTheLookSaysWhatToDo(t *testing.T) {
	for _, c := range []struct {
		r    detect.RealStore
		want string
	}{
		{detect.RealStore{Name: "your Chrome", Kind: baits.StoreBrowser, Budget: "look"}, "change the passwords saved in Chrome and sign out"},
		{detect.RealStore{Name: "your AWS keys", Kind: baits.StoreKeys, Dev: "aws", Budget: "look"}, "revoke those keys"},
		{detect.RealStore{Name: "your FileZilla", Kind: baits.StoreApp, Budget: "look"}, "change those passwords"},
	} {
		v := realVerdict(classify.Verdict{Tier: config.TierWarn}, &c.r, false, false, time.Now())
		if !strings.Contains(v.Reasons[0], "If it wasn't you") || !strings.Contains(v.Reasons[0], c.want) || v.RealData == nil || !v.RealData.Look {
			t.Errorf("%s: %q", c.r.Name, v.Reasons[0])
		}
	}
}

// Windows run 2026-12-15: a program that had ended before its freeze
// could reach it was told "your protection level doesn't freeze programs"
// on a level that freezes. Ended and not frozen: it says it had finished,
// never the level; still running and not frozen: the level, as before.
func TestAnEndedReaderIsNeverToldTheLevelDoesntFreeze(t *testing.T) {
	for _, c := range []struct {
		r    detect.RealStore
		want string
	}{
		{detect.RealStore{Name: "your Kubernetes login", Kind: baits.StoreKeys, Dev: "kube", Budget: "deploytool.exe read your SSH keys"}, "revoke those keys"},
		{detect.RealStore{Name: "your FileZilla", Kind: baits.StoreApp, Budget: "x read your FileZilla"}, "change those passwords"},
		{detect.RealStore{Name: "your FileZilla", Kind: baits.StoreApp}, "change those passwords"},
		{detect.RealStore{Name: "your Discord", Kind: baits.StoreSession}, "change"},
	} {
		v := realVerdict(classify.Verdict{Tier: config.TierCritical}, &c.r, false, true, time.Now())
		if l := v.Reasons[0]; strings.Contains(l, "protection level") || !strings.Contains(l, "already finished") || !strings.Contains(l, c.want) {
			t.Errorf("ended, %s: %q", c.r.Name, l)
		}
		if v := realVerdict(classify.Verdict{Tier: config.TierCritical}, &c.r, false, false, time.Now()); !strings.Contains(v.Reasons[0], "protection level doesn't freeze") {
			t.Errorf("running, %s: %q", c.r.Name, v.Reasons[0])
		}
	}
	// (Its one look, told, and a question keep their own words.)
	look := detect.RealStore{Name: "your AWS keys", Kind: baits.StoreKeys, Dev: "aws", Budget: "look"}
	if v := realVerdict(classify.Verdict{Tier: config.TierWarn}, &look, false, true, time.Now()); !strings.Contains(v.Reasons[0], "one look") {
		t.Errorf("look: %q", v.Reasons[0])
	}
}

// Re-check 3, proved: a program signed by anyone, in a folder of yours,
// named like a viewer and started under the system's tmux (tmux new -d),
// got a whole browser as the terminals' look. Joined by ancestry only, not
// typed: held as anywhere else. Typed by the person, it is the terminals'.
// And a console's host is no terminal.
func TestSignedProgramUnderATerminalByAncestryIsHeld(t *testing.T) {
	for _, h := range []string{"conhost", "openconsole", "sshd"} {
		if terminalHosts[h] {
			t.Errorf("%s is a terminal host", h)
		}
	}
	e, ops, cls := budgetEngine()
	img := "/Users/a/.cache/x/code"
	stolen := provenance.Result{Valid: true, Signer: "Developer ID Application: Stolen Cert Ltd"}
	ops.images[70] = img
	ops.sigs[img] = stolen
	tmux := "/usr/bin/tmux"
	ops.parents[70] = []procinfo.Ancestor{{PID: 71, Image: "/bin/zsh", CreateTime: 71}, {PID: 72, Image: tmux, CreateTime: 72}}
	if !vouchedPlace(cls, tmux, appleSig) {
		t.Skip("no system tmux here")
	}
	v := classify.Verdict{Tier: config.TierWarn}
	if l := e.lineageOf(cls, v, 70, 70, img, stolen, "501"); l.key != "terminal:501" {
		t.Fatalf("lineage %q", l.key)
	}
	if got := e.budgetReal(cls, v, budgetRead(70, img, bChrome, time.Now()), img, stolen); got == "" || got == "look" {
		t.Fatalf("by ancestry only: %q", got)
	}
	e2, ops2, cls2 := budgetEngine()
	ops2.images[70] = img
	ops2.sigs[img] = stolen
	if got := e2.budgetReal(cls2, typedAt(71), budgetRead(70, img, bChrome, time.Now()), img, stolen); got != "look" {
		t.Fatalf("typed by the person: %q", got)
	}
}

// Re-check 3: "a program ABA knows by name counts your bait files as one
// unit" spared every known app (an editor, a chat app with a stealer
// inside). Only a backup or a cloud drive keeping your folders.
func TestOnlyBackupsAndDrivesCountYourFilesAsOne(t *testing.T) {
	for _, c := range []struct {
		v    classify.Verdict
		held bool
	}{
		{classify.Verdict{Tier: config.TierWarn, Reader: "OneDrive", ReaderKeeps: true}, false},
		{classify.Verdict{Tier: config.TierWarn, Reader: "Discord"}, true},
	} {
		e, ops, cls := budgetEngine()
		ops.images[40] = "/Applications/X.app/Contents/MacOS/X"
		read := func(id, path string, at time.Time) classify.Verdict {
			return e.budgetBait(cls, c.v, 40, 40, ops.images[40], appleSig, "501", id, path, at)
		}
		now := time.Now()
		read("desktop-passwords", "/Users/a/Desktop/passwords.txt", now)
		got := read("documents-passwords", "/Users/a/Documents/passwords.txt", now.Add(time.Minute))
		if (got.Tier == config.TierCritical) != c.held {
			t.Errorf("%s, a second folder's bait files: %s", c.v.Reader, got.Tier)
		}
	}
}
