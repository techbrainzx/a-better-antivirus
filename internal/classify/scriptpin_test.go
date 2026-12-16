package classify

import (
	"runtime"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// pinHost is a script host, its script and the command it ran it with, on
// this system.
func pinHost() (host, script, cmd, other string) {
	if runtime.GOOS == "windows" {
		return `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `C:\Users\me\backup.ps1`,
			`powershell.exe -File C:\Users\me\backup.ps1`, `C:\Users\me\other.ps1`
	}
	return "/bin/bash", "/Users/me/backup.sh", "/bin/bash /Users/me/backup.sh", "/Users/me/other.sh"
}

// pinFixture is a classifier with one rule from "It's mine" on the host,
// pinned to its script (fingerprint "aaa"); files maps a file to its
// fingerprint now ("" unreadable), script is what ScriptOf names.
func pinFixture(files map[string]string, script string) (*Classifier, config.IgnoreRule) {
	host, s, cmd, _ := pinHost()
	r := config.IgnoreRule{Path: host, CommandLine: cmd, Baits: []string{"pw"}, Script: s, ScriptSHA256: "aaa"}
	c := &Classifier{Env: DefaultEnv(), Ignore: []config.IgnoreRule{r},
		Hash:        func(p string) string { return files[p] },
		CommandLine: func(uint32) string { return cmd },
		ScriptOf:    func(uint32, string) string { return script }}
	return c, r
}

// covers is ruleCovers, or on Linux the script's part of it alone: there a
// rule pinned to a command also needs its process seen running, started
// the trusted way (start_linux.go), which a made-up PID isn't.
func covers(c *Classifier, r config.IgnoreRule, image string, pid uint32) bool {
	if runtime.GOOS == "linux" {
		return c.scriptSame(r, pid, image)
	}
	return c.ruleCovers(r, image, pid, "", false)
}

// miss is ScriptMiss, checked where a made-up PID can be covered at all
// (see covers): want "" for none.
func miss(t *testing.T, c *Classifier, image, want string) {
	t.Helper()
	if runtime.GOOS == "linux" {
		return
	}
	d := c.ScriptMiss(image, 7, Bait{ID: "pw"}, "", false)
	switch {
	case want == "" && d != nil:
		t.Fatalf("nothing to say, got %+v", d)
	case want != "" && (d == nil || d.Kind != want):
		t.Fatalf("want %s, got %+v", want, d)
	}
}

func TestScriptPinCoversOnlyTheScriptAsItWas(t *testing.T) {
	host, s, _, other := pinHost()
	bait := Bait{ID: "pw"}

	c, r := pinFixture(map[string]string{s: "aaa"}, s)
	if !covers(c, r, host, 7) {
		t.Fatal("the script as it was when you said it was yours must stay trusted")
	}
	miss(t, c, host, "")

	// Edited: a new script, said so.
	c, r = pinFixture(map[string]string{s: "bbb"}, s)
	if covers(c, r, host, 7) {
		t.Fatal("an edited script must not be trusted")
	}
	miss(t, c, host, "scriptEdited")
	if runtime.GOOS != "linux" {
		d := c.ScriptMiss(host, 7, bait, "", false)
		if d.What != "backup."+map[bool]string{true: "ps1", false: "sh"}[runtime.GOOS == "windows"] {
			t.Fatalf("names the script: %+v", d)
		}
	}
	if w := (&BackupDiff{Kind: "scriptEdited", What: "backup.sh"}).Words(); w != "backup.sh has changed since you said it was yours, so ABA treats it as a new script" {
		t.Fatalf("words: %q", w)
	}

	// Unreadable this time (a share that's gone, a disk taken out):
	// never counted as unchanged.
	c, r = pinFixture(map[string]string{s: ""}, s)
	if covers(c, r, host, 7) {
		t.Fatal("a script ABA can't read must not count as unchanged")
	}
	miss(t, c, host, "scriptUnread")

	// A link to the script now pointing at another file (ScriptOf follows
	// links): another script, even with the same fingerprint.
	c, r = pinFixture(map[string]string{s: "aaa", other: "aaa"}, other)
	if covers(c, r, host, 7) {
		t.Fatal("a link pointed at another file must not be trusted")
	}
	miss(t, c, host, "scriptEdited")

	// The host had exited (ScriptOf can't name it): its command names the
	// very file, by its full path.
	c, r = pinFixture(map[string]string{s: "aaa"}, "")
	if !covers(c, r, host, 7) {
		t.Fatal("an exited host whose command names the pinned file by its full path is that script")
	}
	c, r = pinFixture(map[string]string{s: "bbb"}, "")
	if covers(c, r, host, 7) {
		t.Fatal("an exited host's edited script must not be trusted")
	}
}

func TestScriptPinRelativeScriptOfAnExitedHost(t *testing.T) {
	host, s, _, _ := pinHost()
	c, r := pinFixture(map[string]string{s: "aaa"}, "")
	r.CommandLine = "bash backup.sh"
	if runtime.GOOS == "windows" {
		r.CommandLine = "powershell.exe -File backup.ps1"
	}
	c.Ignore = []config.IgnoreRule{r}
	c.CommandLine = func(uint32) string { return r.CommandLine }
	if covers(c, r, host, 7) {
		t.Fatal("a relative script of a host that had exited could be another folder's: not trusted")
	}
	miss(t, c, host, "scriptUnread")
}

func TestScriptPinOfACommandsOwnCode(t *testing.T) {
	host, _, _, _ := pinHost()
	cmd := `/bin/bash -c "ditto ~/Documents /Volumes/B"`
	if runtime.GOOS == "windows" {
		cmd = `powershell.exe -Command "Copy-Item C:\Users\me\Documents D:\B"`
	}
	r := config.IgnoreRule{Path: host, CommandLine: cmd, Baits: []string{"pw"}, ScriptSHA256: CodeSum(cmd)}
	now := cmd
	c := &Classifier{Env: DefaultEnv(), Ignore: []config.IgnoreRule{r}, CommandLine: func(uint32) string { return now }}
	if !covers(c, r, host, 7) {
		t.Fatal("the same command is the same code")
	}
	now = ""
	if covers(c, r, host, 7) {
		t.Fatal("a command ABA can't see isn't the same code")
	}
}

func TestOldScriptRulesArePinnedAtFirstUse(t *testing.T) {
	host, s, cmd, _ := pinHost()
	old := config.IgnoreRule{Path: host, CommandLine: cmd, Baits: []string{"pw"}}
	pinned := old
	pinned.Script, pinned.ScriptSHA256 = s, "aaa"
	program := config.IgnoreRule{Path: host, SHA256: "ccc"}
	c := &Classifier{Env: DefaultEnv(), Ignore: []config.IgnoreRule{old, pinned, program},
		Hash: func(string) string { return "aaa" }, CommandLine: func(uint32) string { return cmd },
		ScriptOf: func(uint32, string) string { return s }}
	if !OldScriptRule(old) || OldScriptRule(pinned) || OldScriptRule(program) {
		t.Fatal("old: a script host's exact command with no script remembered")
	}
	if got := c.Unpinned(host, 7, "", false); runtime.GOOS != "linux" && (len(got) != 1 || !got[0].SameProgram(old)) {
		t.Fatalf("only the old script host's rule is pinned at its first use, got %+v", got)
	}
	if pinned.Repins(pinned) || !old.Repins(pinned) {
		t.Fatal("It's mine on the same command pins the old rule's script, not a rule beside it")
	}
	edited := pinned
	edited.ScriptSHA256 = "bbb"
	if !pinned.Repins(edited) {
		t.Fatal("It's mine again on an edited script replaces the pin")
	}
}
