package engine

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Final test phase, Fedora 45 KDE, last look line 9: VS Code opened with
// `code` typed in Konsole read a bait and was held as "commands run in your
// terminals … a second secret in a day". An app in its own right counts as
// itself, whatever started it (the same count as opened from the menu); a
// command typed there, or a program nothing vouches for, is still the
// terminals'.
func TestAnAppOpenedFromATerminalCountsAsItself(t *testing.T) {
	const code = "/usr/share/code/code"
	codeSig := provenance.Result{Signed: true, Valid: true, Signer: "code"}
	defer func(old func(*classify.Classifier, string, provenance.Result) bool) { ownApp = old }(ownApp)
	ownApp = func(cls *classify.Classifier, image string, sig provenance.Result) bool {
		return image == code && sig.Valid // (classify's TestAnAppByTheSystemsDesktopEntry: the look itself)
	}
	e, ops, cls := budgetEngine()
	env := map[uint32][]string{5795: {"HOME=/home/tester"}}
	cls.Environ = func(pid uint32) []string { return env[pid] }
	typed := typedAt(20)
	fromKonsole := []procinfo.Ancestor{{PID: 5789, Image: "/usr/bin/bash", Exited: true, CreateTime: 5789},
		{PID: 20, Image: "/usr/bin/bash", CreateTime: 20}, {PID: 10, Image: "/usr/bin/konsole", CreateTime: 10}}
	ops.images[5795], ops.sigs[code] = code, codeSig
	ops.parents[5795] = fromKonsole
	l := e.lineageOf(cls, typed, 5795, 5795, code, codeSig, "1000")
	if !strings.HasPrefix(l.key, "program:code|") || l.who != "code" {
		t.Fatalf("VS Code from Konsole: %q (%s)", l.key, l.who)
	}
	if l2 := e.lineageOf(cls, classify.Verdict{Tier: config.TierInfo}, 5795, 5795, code, codeSig, "1000"); l2.key != l.key {
		t.Fatalf("not typed: %q, want %q", l2.key, l.key)
	}
	ops.parents[5795] = []procinfo.Ancestor{{PID: 1026, Image: "/usr/lib/systemd/systemd", CreateTime: 1026}}
	if menu := e.lineageOf(cls, classify.Verdict{Tier: config.TierInfo}, 5795, 5795, code, codeSig, "1000"); menu.key != l.key {
		t.Fatalf("from the menu %q, from Konsole %q: two counts", menu.key, l.key)
	}
	// Still the terminals': VS Code made to run a script as plain Node
	// (`ELECTRON_RUN_AS_NODE=1 code x.js` typed), or with a script option;
	// one whose environment can't be read; one that had ended.
	ops.parents[5795] = fromKonsole
	env[5795] = []string{"HOME=/home/tester", "ELECTRON_RUN_AS_NODE=1"}
	ops.cmds[5795] = code + " /home/tester/x.js"
	if k := e.lineageOf(cls, typed, 5795, 5795, code, codeSig, "1000").key; k != "terminal:1000" {
		t.Fatalf("VS Code run as Node, typed: %q", k)
	}
	env[5795] = []string{"HOME=/home/tester"}
	ops.cmds[5795] = code + " --require /home/tester/x.js"
	if k := e.lineageOf(cls, typed, 5795, 5795, code, codeSig, "1000").key; k != "terminal:1000" {
		t.Fatalf("VS Code with --require, typed: %q", k)
	}
	ops.cmds[5795] = code
	delete(env, 5795)
	if k := e.lineageOf(cls, typed, 5795, 5795, code, codeSig, "1000").key; k != "terminal:1000" {
		t.Fatalf("VS Code whose environment can't be read, typed: %q", k)
	}
	env[5795] = []string{"HOME=/home/tester"}
	if k := e.lineageOf(cls, typed, 5795, 1234, code, codeSig, "1000").key; k != "terminal:1000" {
		t.Fatalf("VS Code that had ended, typed: %q", k)
	}
	// Its helper (the extension host: the same file, a clean command line)
	// under a main process typed with a folder's code to run (code
	// --extensionDevelopmentPath=…, and the like): the terminals', up the
	// install's own chain (a helper's helper); so when the main can't be
	// read. Plain `code` typed: VS Code's own, from its helpers too.
	main := procinfo.Ancestor{PID: 5795, Image: code, CreateTime: 5795}
	host := procinfo.Ancestor{PID: 5800, Image: code, CreateTime: 5800}
	ops.parents[5795] = fromKonsole
	ops.parents[5800] = append([]procinfo.Ancestor{main}, fromKonsole...)
	ops.parents[5801] = append([]procinfo.Ancestor{host, main}, fromKonsole...)
	ops.images[5800], ops.images[5801] = code, code
	ops.cmds[5800], ops.cmds[5801] = code+" --type=utility --utility-sub-type=node.mojom.NodeService", code+" --type=utility"
	env[5800], env[5801] = []string{"HOME=/home/tester"}, []string{"HOME=/home/tester"}
	for _, sw := range []string{"--extensionDevelopmentPath=/home/tester/x", "--extensionTestsPath=/home/tester/x/t", "--extensions-dir=/home/tester/x", "--inspect-extensions=9333"} {
		ops.cmds[5795] = code + " " + sw
		for _, r := range []uint32{5800, 5801} {
			if k := e.lineageOf(cls, typed, r, int64(r), code, codeSig, "1000").key; k != "terminal:1000" {
				t.Fatalf("a helper (pid %d) under code %s typed: %q", r, sw, k)
			}
		}
	}
	ops.cmds[5795] = code
	for _, r := range []uint32{5800, 5801} {
		if k := e.lineageOf(cls, typed, r, int64(r), code, codeSig, "1000").key; k != l.key {
			t.Fatalf("a helper (pid %d) of plain code typed: %q, want %q", r, k, l.key)
		}
	}
	delete(env, 5795)
	if k := e.lineageOf(cls, typed, 5800, 5800, code, codeSig, "1000").key; k != "terminal:1000" {
		t.Fatalf("a helper whose main can't be read: %q", k)
	}
	env[5795] = []string{"HOME=/home/tester", "ELECTRON_RUN_AS_NODE=1"}
	if k := e.lineageOf(cls, typed, 5800, 5800, code, codeSig, "1000").key; k != "terminal:1000" {
		t.Fatalf("a child of code run as Node: %q", k)
	}
	env[5795] = []string{"HOME=/home/tester"}

	// Still the terminals'.
	ops.images[30] = "/usr/bin/cat"
	if k := e.lineageOf(cls, typed, 30, 30, "/usr/bin/cat", provenance.Result{Valid: true, Signer: "coreutils"}, "1000").key; k != "terminal:1000" {
		t.Fatalf("cat typed in Konsole: %q", k)
	}
	stray := "/home/tester/.local/bin/code"
	ops.images[31] = stray
	if k := e.lineageOf(cls, typed, 31, 31, stray, provenance.Result{}, "1000").key; k != "terminal:1000" {
		t.Fatalf("a program called code nobody vouches for: %q", k)
	}
}
