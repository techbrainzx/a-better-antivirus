package engine

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// An allowance for an interpreter is for the script it ran, not for every
// script that interpreter runs (re-check 3: "python3 allowed" was any
// Python in the lineage); and one taken back (aba allow remove) is gone
// at the next Configure.
func TestAnAllowanceIsForTheScript(t *testing.T) {
	e, ops, cls := budgetEngine()
	now := time.Now()
	units := []string{budgetStoreUnit(&bChrome, now).key, budgetStoreUnit(&bBrave, now).key}
	py := "/usr/bin/python3"
	if runtime.GOOS == "windows" {
		py = `C:\Program Files\Python312\python.exe`
	}
	dir := t.TempDir()
	one, two := filepath.Join(dir, "one.py"), filepath.Join(dir, "two.py")
	for _, f := range []string{one, two} {
		if err := os.WriteFile(f, []byte("print(1)\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for pid, script := range map[uint32]string{30: one, 31: two, 32: one} {
		ops.images[pid], ops.cmds[pid] = py, `"`+py+`" `+script
	}
	prog := e.progID(30, py)
	if !strings.HasPrefix(prog, py+"\x00"+realPath(one)+"\x00") {
		t.Fatalf("progID = %q", prog)
	}
	e.budget.allowFor("terminal:501", prog, units, now)
	if got := e.budgetReal(cls, typedAt(99), budgetRead(31, py, bBrave, now.Add(time.Minute)), py, appleSig); got == "" {
		t.Errorf("another script of the same python3 rode the allowance")
	}
	e2, ops2, cls2 := budgetEngine()
	for pid, script := range map[uint32]string{30: one, 32: one} {
		ops2.images[pid], ops2.cmds[pid] = py, `"`+py+`" `+script
	}
	e2.budget.allowFor("terminal:501", e2.progID(30, py), units, now)
	e2.budgetReal(cls2, typedAt(99), budgetRead(32, py, bChrome, now.Add(time.Minute)), py, appleSig)
	if got := e2.budgetReal(cls2, typedAt(99), budgetRead(32, py, bBrave, now.Add(2*time.Minute)), py, appleSig); got != "" {
		t.Errorf("the allowed script itself was held: %q", got)
	}

	// Always allow, then taken back.
	e3, ops3, cls3 := budgetEngine()
	ops3.images[40], ops3.cmds[40] = py, `"`+py+`" `+one
	ops3.images[41], ops3.cmds[41] = py, `"`+py+`" `+one
	st := &config.State{}
	st.NoteBudgetAlways(config.BudgetAlways{Lineage: "terminal:501", Image: py, Prog: e3.progID(40, py), Units: units, At: now})
	e3.Configure(config.Default(), st)
	e3.budgetReal(cls3, typedAt(99), budgetRead(40, py, bChrome, now), py, appleSig)
	if got := e3.budgetReal(cls3, typedAt(99), budgetRead(40, py, bBrave, now.Add(time.Minute)), py, appleSig); got != "" {
		t.Fatalf("always allowed, still held: %q", got)
	}
	if _, ok := st.TakeBackAlways(1); !ok || len(st.BudgetAlways) != 0 {
		t.Fatalf("not taken back: %+v", st.BudgetAlways)
	}
	e3.Configure(config.Default(), st)
	e3.budgetReal(cls3, typedAt(98), budgetRead(41, py, bChrome, now.Add(2*time.Hour)), py, appleSig)
	if got := e3.budgetReal(cls3, typedAt(98), budgetRead(41, py, bBrave, now.Add(2*time.Hour+time.Minute)), py, appleSig); got == "" {
		t.Errorf("taken back, still allowed")
	}
}

// "Always allow" under your terminals only for a command you typed.
func TestAlwaysAllowOnlyForATypedCommand(t *testing.T) {
	m := &classify.BudgetMark{Lineage: "terminal:501", Image: "/usr/bin/rsync", Units: []string{"store:a", "store:b"}}
	if m.AlwaysOffered() {
		t.Errorf("offered for a command a program ran in a terminal's group")
	}
	m.Typed = true
	if !m.AlwaysOffered() {
		t.Errorf("not offered for a typed command")
	}
	p := &classify.BudgetMark{Lineage: "program:Some Signer|/Applications/X.app", Image: "/Applications/X.app/x", Units: []string{"store:a"}}
	if !p.AlwaysOffered() || !strings.HasPrefix(p.Lineage, "program:") {
		t.Errorf("not offered for an app's own lineage")
	}
}

// Re-check 4: an Always allow given to a typed rsync was used by an rsync
// started from tmux new -d. Under your terminals a lasting allowance is
// for a command really typed; an Unfreeze once (the day's) as before.
func TestAlwaysAllowIsForATypedCommandOnly(t *testing.T) {
	e, ops, cls := budgetEngine()
	now := time.Now()
	units := []string{budgetStoreUnit(&bChrome, now).key, budgetStoreUnit(&bBrave, now).key}
	rsync, tmux := "/usr/bin/rsync", "/usr/bin/tmux"
	if runtime.GOOS == "windows" {
		rsync, tmux = `C:\msys64\usr\bin\rsync.exe`, `C:\msys64\usr\bin\tmux.exe`
	}
	st := &config.State{}
	st.NoteBudgetAlways(config.BudgetAlways{Lineage: "terminal:501", Image: rsync, Prog: rsync, Units: units, At: now})
	e.Configure(config.Default(), st)
	ops.images[70], ops.images[71] = rsync, tmux
	ops.parents[70] = []procinfo.Ancestor{{PID: 71, Image: tmux, CreateTime: 71}}
	if line := e.lineageOf(cls, classify.Verdict{}, 70, 70, rsync, appleSig, "501"); line.key != "terminal:501" {
		t.Skipf("tmux isn't a terminal here (%s)", line.key)
	}
	if got := e.budgetReal(cls, classify.Verdict{Tier: config.TierWarn}, budgetRead(70, rsync, bChrome, now.Add(time.Minute)), rsync, appleSig); got == "" {
		t.Errorf("an rsync not typed rode the typed one's Always allow")
	}
	// The typed one still may.
	ops.images[72] = rsync
	if got := e.budgetReal(cls, typedAt(20), budgetRead(72, rsync, bBrave, now.Add(2*time.Minute)), rsync, appleSig); got != "" {
		t.Errorf("the typed rsync, always allowed, held: %q", got)
	}
}

// Re-check 4: an interpreter's allowance was keyed on the script as
// written (build.py in any folder) and input piped in fell back to any
// script. Now: the script's real file, with its size and change time;
// none (piped in, -c): that process only, never offered for good.
func TestAnAllowanceIsForTheScriptFile(t *testing.T) {
	e, ops, _ := budgetEngine()
	py, sh, perl, php := "/usr/bin/python3", "/bin/bash", "/usr/bin/perl", "/usr/bin/php"
	if runtime.GOOS == "windows" {
		py, sh = `C:\Program Files\Python312\python.exe`, `C:\Program Files\Python312\python.exe`
		perl, php = `C:\Strawberry\perl\bin\perl.exe`, `C:\php\php.exe`
	}
	q := func(s string) string { return `"` + s + `"` }
	a, b := t.TempDir(), t.TempDir()
	for _, d := range []string{a, b} {
		if err := os.WriteFile(filepath.Join(d, "build.py"), []byte("print(1)\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dirs := map[uint32]string{1: a, 2: b}
	old := processDir
	processDir = func(pid uint32) string { return dirs[pid] }
	defer func() { processDir = old }()
	ops.cmds[1], ops.cmds[2] = q(py)+" build.py", q(py)+" build.py"
	ka, kb := e.progID(1, py), e.progID(2, py)
	if !strings.Contains(ka, realPath(filepath.Join(a, "build.py"))) || ka == kb {
		t.Errorf("build.py in two folders: %q, %q", ka, kb)
	}
	// Edited: ask again.
	if err := os.WriteFile(filepath.Join(a, "build.py"), []byte("print(2) # more\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if e.progID(1, py) == ka {
		t.Errorf("an edited script kept its allowance key")
	}
	once := map[uint32]string{3: q(py) + " -", 4: q(py), 5: q(py) + " -c print(1)", 6: q(sh) + " -c ls", 7: q(py) + " gone.py",
		10: q(perl) + " -E say " + q(filepath.Join(a, "build.py")), 11: q(php) + " -r echo " + q(filepath.Join(a, "build.py"))}
	for pid, c := range once {
		ops.cmds[pid] = c
		img := py
		switch pid {
		case 6:
			img = sh
		case 10:
			img = perl
		case 11:
			img = php
		}
		k := e.progID(pid, img)
		if !strings.Contains(k, "\x00"+progOnce) {
			t.Errorf("%q: %q, not that process only", c, k)
		}
		m := &classify.BudgetMark{Lineage: "program:x|y", Image: img, Prog: k, Units: []string{"store:a"}, Typed: true}
		if m.AlwaysOffered() {
			t.Errorf("%q: Always allow offered with no script file", c)
		}
	}
	if w := ProgWords(ka); strings.Contains(w, "\x00") || !strings.HasSuffix(w, "build.py") {
		t.Errorf("in words: %q", w)
	}
	// A module stays by its name; a tool that isn't an interpreter by its file.
	ops.cmds[8] = q(py) + " -m pip install x"
	if k := e.progID(8, py); k != py+"\x00-m pip" {
		t.Errorf("module: %q", k)
	}
	if k := e.progID(9, "/bin/cat"); k != "/bin/cat" {
		t.Errorf("cat: %q", k)
	}
}

// Re-check 5 (M12): on the bait side too, a lasting allowance under the
// terminals' lineage is used only by a command really typed: a cat that
// tmux new -d ran doesn't ride the typed one's Always allow.
func TestAlwaysAllowOnBaitsIsForATypedCommandOnly(t *testing.T) {
	e, ops, cls := budgetEngine()
	now := time.Now()
	cat, tmux := "/bin/cat", "/usr/bin/tmux"
	if runtime.GOOS == "windows" {
		cat, tmux = `C:\msys64\usr\bin\cat.exe`, `C:\msys64\usr\bin\tmux.exe`
	}
	exodus, brave := "/Users/a/Library/Application Support/Exodus/x", "/Users/a/Library/Application Support/BraveSoftware/x"
	units := []string{budgetBaitUnit("exodus", exodus), budgetBaitUnit("brave", brave)}
	st := &config.State{}
	st.NoteBudgetAlways(config.BudgetAlways{Lineage: "terminal:501", Image: cat, Prog: cat, Units: units, At: now})
	e.Configure(config.Default(), st)
	ops.images[70], ops.images[71], ops.images[72] = cat, tmux, cat
	ops.parents[70] = []procinfo.Ancestor{{PID: 71, Image: tmux, CreateTime: 71}}
	if line := e.lineageOf(cls, classify.Verdict{}, 70, 70, cat, appleSig, "501"); line.key != "terminal:501" {
		t.Skipf("tmux isn't a terminal here (%s)", line.key)
	}
	notTyped := classify.Verdict{Tier: config.TierWarn}
	e.budgetBait(cls, notTyped, 70, 70, cat, appleSig, "501", "exodus", exodus, now)
	if v := e.budgetBait(cls, notTyped, 70, 70, cat, appleSig, "501", "brave", brave, now.Add(time.Minute)); v.Tier != config.TierCritical {
		t.Errorf("a cat not typed rode the typed one's Always allow: %s", v.Tier)
	}
	for i, b := range []struct{ id, path string }{{"exodus", exodus}, {"brave", brave}} {
		if v := e.budgetBait(cls, typedAt(20), 72, 72, cat, appleSig, "501", b.id, b.path, now.Add(time.Duration(2+i)*time.Minute)); v.Tier == config.TierCritical {
			t.Errorf("the typed cat, always allowed, held at %s", b.id)
		}
	}
}

// Re-check 5 (M9): code given on an interpreter's command line, not a
// script file: that one process only.
func TestCodeOnTheCommandLineIsInline(t *testing.T) {
	for cmd, want := range map[string]bool{
		"python3 -c print(1)":            true,
		"bash -c 'ls'":                   true,
		"bash -lc 'ls'":                  true,
		"node -e 'x()'":                  true,
		"node --eval 'x()'":              true,
		"node -p 1":                      true,
		"perl -e 'print 1'":              true,
		"perl -E 'say 1'":                true,
		"php -r 'echo 1;'":               true,
		"powershell -Command Get-Item x": true,
		"python3 -u build.py":            false,
		"python3 build.py -c x":          false,
		"node --check app.js":            false,
		"ruby -r json script.rb":         false,
		"bash deploy.sh":                 false,
		"python3":                        false,
	} {
		if got := inlineCode(cmd); got != want {
			t.Errorf("%q: inline %v, want %v", cmd, got, want)
		}
	}
}
