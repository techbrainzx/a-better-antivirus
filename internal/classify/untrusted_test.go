package classify

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/untrusted"
)

// untrustedPlace is a marked folder in a temporary place (it must exist:
// matching resolves links), a program in it, and a launcher elsewhere.
func untrustedPlace(t *testing.T) (dir, game, python string) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "Cracked games")
	if err := os.MkdirAll(filepath.Join(dir, "Game One"), 0o755); err != nil {
		t.Fatal(err)
	}
	game, python = filepath.Join(dir, "Game One", "game"), "/usr/bin/python3"
	if runtime.GOOS == "windows" {
		game, python = game+".exe", `C:\Windows\py.exe`
	}
	return dir, game, python
}

// A program from a marked folder is critical before anything that would
// let it through: a trust rule for it, a valid signature.
func TestUntrustedBeatsTrusted(t *testing.T) {
	dir, game, _ := untrustedPlace(t)
	c := &Classifier{Env: DefaultEnv(), Ignore: []config.IgnoreRule{{Path: game, Note: "It's mine"}},
		Untrusted: untrusted.NewMatcher([]config.UntrustedFolder{{Path: dir}})}
	bait := Bait{ID: "discord"}
	signed := provenance.Result{Signed: true, Valid: true, Signer: "Contoso"}
	for _, v := range []Verdict{c.Prelim(game, 0, bait), c.Final(game, 0, bait, signed)} {
		if v.Tier != config.TierCritical || v.Ignored || v.Untrusted == nil || v.Untrusted.Folder != dir || v.Untrusted.From != game {
			t.Fatalf("untrusted program let through: %+v", v)
		}
	}
	// Taken off the list: the rule applies again.
	c.Untrusted = nil
	if v := c.Prelim(game, 0, bait); !v.Ignored || v.Untrusted != nil {
		t.Fatalf("after the folder is removed: %+v", v)
	}
}

// Who counts: a script a launcher ran from it, everything the untrusted
// program started however deep (also when it has exited), and what the
// service marked at its start; never a program elsewhere with no such
// parent.
func TestUntrustedLineage(t *testing.T) {
	dir, game, python := untrustedPlace(t)
	script := filepath.Join(dir, "steal.py")
	shell := "/bin/sh"
	if runtime.GOOS == "windows" {
		shell = `C:\Windows\System32\cmd.exe`
	}
	m := untrusted.NewMatcher([]config.UntrustedFolder{{Path: dir}})
	cmds := map[uint32]string{10: python + ` "` + script + `" --fast`, 20: shell + " -c true", 30: shell}
	chains := map[uint32][]procinfo.Ancestor{
		20: {{PID: 19, Image: game, Exited: true}},                                                            // started by the game, which has exited
		30: {{PID: 29, Image: shell}, {PID: 28, Image: python, CmdLine: python + " " + script, Exited: true}}, // two deep, under the script
		40: {{PID: 39, Image: shell}},                                                                         // nothing untrusted above it
	}
	c := &Classifier{Env: DefaultEnv(), Untrusted: m,
		CommandLine: func(pid uint32) string { return cmds[pid] },
		Ancestors:   func(pid uint32) []procinfo.Ancestor { return chains[pid] },
		Marked: func(pid uint32) (string, string, bool) {
			if pid == 50 {
				return dir, game, true
			}
			return "", "", false
		}}
	for _, tc := range []struct {
		name  string
		image string
		pid   uint32
		from  string
	}{
		{"its own program", game, 0, game},
		{"a script a launcher ran", python, 10, script},
		{"what it started, after it exited", shell, 20, game},
		{"two deep, under the script", shell, 30, script},
		{"marked by the service at its start", shell, 50, game},
	} {
		u := c.UntrustedOf(tc.image, tc.pid)
		if u == nil || u.Folder != dir || u.From != tc.from {
			t.Errorf("%s: %+v", tc.name, u)
		}
	}
	if u := c.UntrustedOf(shell, 40); u != nil {
		t.Errorf("a program with nothing untrusted above it: %+v", u)
	}
	if u := c.UntrustedOf(filepath.Join(dir+"2", "game"), 0); u != nil {
		t.Errorf("a folder whose name only starts the same: %+v", u)
	}
	// The record's view of an exited reader: its command line isn't read off the live PID.
	c.Exited = 10
	if u := c.UntrustedOf(python, 10); u != nil {
		t.Errorf("an exited reader's PID was read live: %+v", u)
	}
}

// The traps whose verdict is what the program did (a swap, a password
// window, Defender changed, a hidden desktop): a warning becomes critical
// for an untrusted program, keeping what the trap found.
func TestStrictMakesTrapsCritical(t *testing.T) {
	dir, game, _ := untrustedPlace(t)
	c := &Classifier{Env: DefaultEnv(), Untrusted: untrusted.NewMatcher([]config.UntrustedFolder{{Path: dir}})}
	warn := Verdict{Tier: config.TierWarn, Reasons: []string{"changed Defender"}, Evasion: true}
	v := c.Strict(warn, game, 0)
	if v.Tier != config.TierCritical || v.Untrusted == nil || !v.Evasion || len(v.Reasons) != 2 || v.Reasons[1] != "changed Defender" {
		t.Fatalf("strict: %+v", v)
	}
	if v := c.Strict(warn, "/opt/other/app", 0); v.Tier != config.TierWarn || v.Untrusted != nil {
		t.Fatalf("a program elsewhere made strict: %+v", v)
	}
	if v := StrictWith(warn, nil); v.Tier != config.TierWarn {
		t.Fatalf("no mark: %+v", v)
	}
	// Nothing marked: nothing is untrusted, and nothing is asked.
	if (&Classifier{}).IsUntrusted(game, 1) {
		t.Fatal("untrusted with no folder marked")
	}
}
