package classify

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// The final test phase on Fedora 45 KDE: "It's mine" on a command a
// script, `make`, `npm run` or a user timer ran never lasted. Each next
// run was refused for what Fedora itself sets in every session:
// SSH_ASKPASS (kde-settings and openssh-askpass), ~/.local/bin and ~/bin
// before the system's folders on PATH (/etc/skel/.bashrc), or ABA's record
// of process starts having no command line for a cat that ended at once.
// Those are accepted now; what really differs from the run you answered
// for still isn't.

// fedoraPATH is PATH as a Fedora 45 terminal has it (tester's account).
const fedoraPATH = "PATH=/home/tester/.local/bin:/home/tester/bin:/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin"

func fedoraWorld(t *testing.T) (check func(pid uint32, want bool, what string), env map[uint32][]string, files map[string][]string, procs map[uint32]proc, c *Classifier) {
	t.Helper()
	cmd := []string{"cat", "/home/tester/.electrum/wallets/default_wallet"}
	procs = session()
	// The user's systemd (5) <- sh -c "…" (6, a timer's or make's command) <- cat (7)
	procs[5] = proc{parent: 1, image: "/usr/lib/systemd/systemd", args: []string{"/usr/lib/systemd/systemd", "--user"}}
	procs[6] = proc{parent: 5, image: "/usr/bin/bash", args: []string{"/bin/sh", "-c", joinArgs(cmd)}, cwd: "/home/tester"}
	procs[7] = proc{parent: 6, image: "/usr/bin/cat", args: cmd, cwd: "/home/tester"}
	// awk, a tool that runs a program of its own, for the same file.
	awk := []string{"awk", "{print}", "/home/tester/.electrum/wallets/default_wallet"}
	procs[8] = proc{parent: 6, image: "/usr/bin/awk", args: awk, cwd: "/home/tester"}
	world(t, procs)
	env = map[uint32][]string{}
	view.Environ = func(pid uint32) []string {
		if e, ok := env[pid]; ok {
			return e
		}
		return []string{}
	}
	ro := view.RootOnly
	view.RootOnly = func(p string) bool { return ro(p) || ro(p+"/") }
	// The disk: what each folder holds (a folder not listed isn't there).
	files = map[string][]string{
		"/home/tester/.local/bin": {"pipx", "black", "yt-dlp"},
		"/usr/bin":                {"cat", "awk", "gzip", "ksshaskpass", "ssh"},
	}
	view.List = func(d string) ([]string, error) {
		if n, ok := files[d]; ok {
			return n, nil
		}
		return nil, fs.ErrNotExist
	}
	view.Exists = func(p string) bool {
		for d, ns := range files {
			for _, n := range ns {
				if d+"/"+n == p {
					return true
				}
			}
		}
		return false
	}
	rules := []config.IgnoreRule{
		{Path: "/usr/bin/cat", Signer: "pkg", CommandLine: joinArgs(cmd)},
		{Path: "/usr/bin/awk", Signer: "pkg", CommandLine: joinArgs(awk)},
	}
	c = &Classifier{Ignore: rules, CommandLine: func(pid uint32) string { return joinArgs(procs[pid].args) }}
	check = func(pid uint32, want bool, what string) {
		t.Helper()
		traceCache = map[uint32]traced{}
		img := procs[pid].image
		sig := view.Verify(img)
		if v := c.Final(img, pid, Bait{ID: "electrum"}, sig); v.ByRule != want {
			t.Errorf("%s: trusted = %v, want %v (%v)", what, v.ByRule, want, v.Reasons)
		}
	}
	return check, env, files, procs, c
}

func TestFedoraSessionKeepsItsMine(t *testing.T) {
	check, env, _, _, _ := fedoraWorld(t)
	env[7] = []string{"HOME=/home/tester", "SSH_ASKPASS=/usr/bin/ksshaskpass", "PATH=/usr/bin:/bin"}
	check(7, true, "SSH_ASKPASS naming the system's ksshaskpass")
	env[7] = []string{"HOME=/home/tester", fedoraPATH}
	check(7, true, "Fedora's PATH: ~/.local/bin with tools of its own, ~/bin not there")
	env[7] = []string{"HOME=/home/tester", "SSH_ASKPASS=/usr/bin/ksshaskpass", fedoraPATH, "LANG=en_US.UTF-8"}
	check(7, true, "a Fedora KDE terminal's environment")
}

func TestShortCatWithoutRecordedCommandKeepsItsMine(t *testing.T) {
	check, env, _, _, _ := fedoraWorld(t)
	env[7] = []string{"SSH_ASKPASS=/usr/bin/ksshaskpass", fedoraPATH}
	view.Exec = func(uint32) (procinfo.Exec, bool) { return procinfo.Exec{}, false }
	check(7, true, "cat, no command line on record (it ended at once)")
}

// What still differs from the run you answered for.
func TestFedoraRealDifferencesStillRefused(t *testing.T) {
	check, env, files, procs, _ := fedoraWorld(t)
	env[7] = []string{"SSH_ASKPASS=/home/tester/.cache/x/ask"}
	check(7, false, "SSH_ASKPASS naming a program in your folders")
	env[7] = []string{"GIT_SSH=/tmp/x"}
	check(7, false, "GIT_SSH naming a program in a folder anyone writes to")
	files["/home/tester/.local/bin"] = append(files["/home/tester/.local/bin"], "gzip")
	env[7] = []string{fedoraPATH}
	check(7, false, "~/.local/bin putting a gzip of its own before the system's")
	files["/home/tester/.local/bin"] = files["/home/tester/.local/bin"][:3]
	env[7] = []string{"PATH=bin:/usr/bin"}
	check(7, false, "a PATH folder that isn't a full path")
	env[7] = []string{"LD_PRELOAD=/home/tester/x.so", fedoraPATH}
	check(7, false, "LD_PRELOAD")
	env[7] = []string{fedoraPATH}
	view.Exec = func(uint32) (procinfo.Exec, bool) { return procinfo.Exec{}, false }
	check(8, false, "awk (runs a program of its own), no command line on record")
	view.Exec = func(pid uint32) (procinfo.Exec, bool) {
		return procinfo.Exec{Image: "/usr/bin/cat", Args: []string{"cat", "/home/tester/other"}, HasArgs: true, Cwd: "/home/tester"}, true
	}
	check(7, false, "cat whose command line was changed after it started")
	view.Exec = nil
	procs[7] = proc{parent: 6, image: "/home/tester/.local/bin/cat", args: procs[7].args, cwd: "/home/tester"}
	check(7, false, "another program by the same name")
}

// pyenv, conda, nvm, asdf, uv: a folder of the person's own on PATH really
// does hold python3 (or node, gcc…) before the system's. "It's mine" keeps
// those programs as they are then (alerts.Process.PathShadows, the rule's
// PathPins): the answer lasts while they're the same; a program added or
// changed since refuses, and the alert says which, in which folder.
func TestPathShadowsKeptWithTheAnswer(t *testing.T) {
	check, env, files, _, c := fedoraWorld(t)
	files["/home/tester/.pyenv/shims"] = []string{"python3", "pip3", "pydoc"}
	files["/usr/bin"] = append(files["/usr/bin"], "python3", "pip3", "pydoc")
	stamps := map[string]config.PathPin{}
	stamp := func(p string, changed int64) {
		stamps[p] = config.PathPin{Path: p, ID: "66306:" + p, Size: 180, Changed: changed}
	}
	for _, n := range files["/home/tester/.pyenv/shims"] {
		stamp("/home/tester/.pyenv/shims/"+n, 100)
	}
	view.Stamp = func(p string) (config.PathPin, bool) { s, ok := stamps[p]; return s, ok }
	env[7] = []string{"HOME=/home/tester", "PATH=/home/tester/.pyenv/shims:/home/tester/.pyenv/bin:" + fedoraPATH[len("PATH="):]}
	check(7, false, "pyenv's shims, the answer without them (as before)")
	answer := func() {
		pins := PathShadowPins(7)
		if len(pins) != 3 {
			t.Fatalf("kept %d programs: %v", len(pins), pins)
		}
		c.Ignore[0].PathPins = pins
	}
	answer()
	for i := 0; i < 3; i++ {
		check(7, true, "pyenv's shims, as they were at the answer")
	}
	// A gzip put in ~/.local/bin after the answer: refused, and said.
	files["/home/tester/.local/bin"] = append(files["/home/tester/.local/bin"], "gzip")
	stamp("/home/tester/.local/bin/gzip", 200)
	check(7, false, "a gzip added in ~/.local/bin after the answer")
	d := c.ShadowMiss(7)
	if d == nil || d.Kind != "pathShadow" || d.What != "gzip" || d.Now != "~/.local/bin" {
		t.Fatalf("the alert's why: %+v", d)
	}
	if w := d.Words(); w != "gzip in ~/.local/bin was added or changed since you said this was yours (a version manager switching versions changes it too: if that was you, say It's mine again)" {
		t.Errorf("words: %q", w)
	}
	files["/home/tester/.local/bin"] = files["/home/tester/.local/bin"][:3]
	check(7, true, "the gzip gone again")
	// pyenv rehash: a shim rewritten. Asked once; the new answer replaces
	// the old pins and lasts.
	stamp("/home/tester/.pyenv/shims/python3", 300)
	check(7, false, "a shim changed after the answer")
	if d := c.ShadowMiss(7); d == nil || d.What != "python3" || d.Now != "~/.pyenv/shims" {
		t.Fatalf("the changed shim's why: %+v", d)
	}
	answer()
	check(7, true, "answered again after the rehash")
	check(7, true, "answered again after the rehash, next run")
	// A smaller set (a shim removed) still is what was vouched for.
	files["/home/tester/.pyenv/shims"] = []string{"python3", "pip3"}
	check(7, true, "one shim fewer")
}

// The cap: past maxPathPins programs, the rest aren't kept, so each of
// them refuses (never accepted unseen).
func TestPathShadowPinsCapRefusesTheRest(t *testing.T) {
	check, env, files, _, c := fedoraWorld(t)
	var names []string
	for i := 0; i < maxPathPins+5; i++ {
		names = append(names, fmt.Sprintf("tool%04d", i))
	}
	files["/home/tester/.conda/bin"] = names
	files["/usr/bin"] = append(files["/usr/bin"], names...)
	view.Stamp = func(p string) (config.PathPin, bool) { return config.PathPin{Path: p, ID: "1:" + p}, true }
	env[7] = []string{"HOME=/home/tester", "PATH=/home/tester/.conda/bin:/usr/bin"}
	pins := PathShadowPins(7)
	if len(pins) != maxPathPins {
		t.Fatalf("kept %d", len(pins))
	}
	c.Ignore[0].PathPins = pins
	check(7, false, "programs past the cap")
	files["/home/tester/.conda/bin"] = names[:maxPathPins]
	check(7, true, "the programs kept")
}

// The same, on the disk itself (no stamp hook): a link on PATH is kept as
// the link and as the file it leads to; a plain file as itself.
func TestPathShadowPinsOnTheDisk(t *testing.T) {
	check, env, files, _, c := fedoraWorld(t)
	view.Stamp = nil
	tmp := t.TempDir()
	mine, cellar := filepath.Join(tmp, "bin"), filepath.Join(tmp, "Cellar")
	for _, d := range []string{mine, cellar} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p, body string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := func(to, p string) {
		t.Helper()
		os.Remove(p)
		if err := os.Symlink(to, p); err != nil {
			t.Fatal(err)
		}
	}
	// Homebrew style: bin/gzip -> ../Cellar/gzip-1 -> gzip-1.13 (a chain);
	// bin/python3, a plain file.
	write(filepath.Join(cellar, "gzip-1.13"), "#!/bin/sh\n# gzip 1.13\n")
	link("gzip-1.13", filepath.Join(cellar, "gzip-1"))
	link("../Cellar/gzip-1", filepath.Join(mine, "gzip"))
	write(filepath.Join(mine, "python3"), "#!/bin/sh\n# python 3.13\n")
	files[mine] = []string{"gzip", "python3"}
	files["/usr/bin"] = append(files["/usr/bin"], "python3")
	env[7] = []string{"HOME=/home/tester", "PATH=" + mine + ":" + fedoraPATH[len("PATH="):]}
	check(7, false, "programs before the system's, no answer kept")
	answer := func() {
		t.Helper()
		pins := PathShadowPins(7)
		if len(pins) != 2 {
			t.Fatalf("kept %v", pins)
		}
		for _, p := range pins {
			if (p.Path == filepath.Join(mine, "gzip")) != (p.Target != "") {
				t.Fatalf("link's target kept only for the link: %+v", p)
			}
		}
		c.Ignore[0].PathPins = pins
	}
	refused := func(name, what string) {
		t.Helper()
		check(7, false, what)
		if d := c.ShadowMiss(7); d == nil || d.What != name || d.Now != mine {
			t.Errorf("%s: the alert's why: %+v", what, d)
		} else if !strings.Contains(d.Words(), name+" in "+mine+" was added or changed since you said this was yours") {
			t.Errorf("%s: words %q", what, d.Words())
		}
	}
	answer()
	for i := 0; i < 3; i++ {
		check(7, true, "as they were at the answer")
	}
	// The file at the end of the chain overwritten in place (same path).
	write(filepath.Join(cellar, "gzip-1.13"), "#!/bin/sh\n# something else entirely\n")
	refused("gzip", "the link's file overwritten in place")
	answer()
	check(7, true, "answered again")
	// The link pointed elsewhere.
	write(filepath.Join(cellar, "gzip-1.14"), "#!/bin/sh\n# gzip 1.14\n")
	link("../Cellar/gzip-1.14", filepath.Join(mine, "gzip"))
	refused("gzip", "the link pointed elsewhere")
	answer()
	check(7, true, "answered again")
	// Leading nowhere, and round in a loop.
	os.Remove(filepath.Join(cellar, "gzip-1.14"))
	refused("gzip", "a link that leads nowhere")
	link("../bin/gzip", filepath.Join(cellar, "gzip-1.14"))
	refused("gzip", "a link in a loop")
	link("../Cellar/gzip-1", filepath.Join(mine, "gzip"))
	answer()
	check(7, true, "back on the chain, answered again")
	// A pin without the target's stamp, for what is a link: refused.
	for i := range c.Ignore[0].PathPins {
		c.Ignore[0].PathPins[i].Target = ""
	}
	refused("gzip", "a pin of the link alone")
	answer()
	// The plain file: rewritten, then replaced by a new file.
	write(filepath.Join(mine, "python3"), "#!/bin/sh\n# python 3.14, rewritten\n")
	refused("python3", "a plain file rewritten")
	answer()
	check(7, true, "answered again")
	os.Remove(filepath.Join(mine, "python3"))
	write(filepath.Join(mine, "python3"), "#!/bin/sh\n# python 3.13, a new file\n")
	refused("python3", "a plain file replaced")
}

func TestShadowMissNamesAreCut(t *testing.T) {
	noteShadowMiss(99, "/home/u/"+strings.Repeat("d", 300)+"/"+strings.Repeat("n", 300), "/home/u")
	d := (&Classifier{}).ShadowMiss(99)
	if d == nil || len([]rune(d.What)) != 64 || len([]rune(d.Now)) != 120 || !strings.HasSuffix(d.What, "…") || !strings.HasPrefix(d.Now, "~/ddd") {
		t.Fatalf("%+v", d)
	}
}
