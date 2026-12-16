package classify

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// The blocklist ("Not mine") is checked before everything else: your
// rules, the built-in exceptions and every "looks legitimate" pass.
func TestBlocklistComesFirst(t *testing.T) {
	image := "/home/sam/Downloads/NitroGen"
	if runtime.GOOS == "windows" {
		image = `C:\Users\sam\Downloads\NitroGen.exe`
	}
	const sum = "4f2a000000000000000000000000000000000000000000000000000000000000"
	c := &Classifier{Env: DefaultEnv(), Hash: func(string) string { return sum },
		Ignore: []config.IgnoreRule{{Path: image, SHA256: sum, Note: "trusted from an alert"}}}
	bait := Bait{ID: "discord"}
	if v := c.Prelim(image, 0, bait); !v.Ignored {
		t.Fatalf("the rule doesn't apply to start with: %+v", v)
	}
	since := time.Date(2026, 12, 6, 11, 0, 0, 0, time.Local)
	c.Blocklist = []config.BlockEntry{{SHA256: strings.ToUpper(sum), Path: "/elsewhere", AlertID: "20261206-110000-aaaa", Since: since, Name: "NitroGen"}}
	for _, v := range []Verdict{c.Prelim(image, 0, bait), c.Final(image, 0, bait, provenance.Result{Signed: true, Valid: true, Signer: "Contoso"})} {
		if !v.Blocked || v.Ignored || v.Tier != config.TierCritical || v.NoStop || v.HighAlert {
			t.Fatalf("blocked file let through: %+v", v)
		}
		// (plain words, when and on what: never the alert's number)
		if v.Reasons[0] != "on ABA's blocklist since you pressed Not mine on NitroGen on Dec 6 at 11:00" || strings.Contains(v.Reasons[0], "aaaa") {
			t.Errorf("reason %q", v.Reasons[0])
		}
		if m := v.Dispute; m == nil || m.On != "NitroGen" || !m.At.Equal(since) || !m.Until.IsZero() {
			t.Errorf("mark %+v", m)
		}
	}
	// Another file at the same path isn't on it (it's pinned to the file).
	c.Hash = func(string) string { return "ffff" + sum[4:] }
	if v := c.Prelim(image, 0, bait); v.Blocked {
		t.Fatal("another file blocked by a fingerprint entry")
	}
}

func TestHighAlertNeedsItsPublisherAndEnds(t *testing.T) {
	image := "/opt/google/chrome/chrome"
	if runtime.GOOS == "windows" {
		image = `C:\Program Files\Google\Chrome\Application\chrome.exe`
	}
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	old := timeNow
	t.Cleanup(func() { timeNow = old })
	timeNow = func() time.Time { return now }
	c := &Classifier{Env: DefaultEnv(), Blocklist: []config.BlockEntry{{Path: image, Signer: "Google LLC", Until: now.Add(7 * 24 * time.Hour), AlertID: "a"}}}
	google := provenance.Result{Signed: true, Valid: true, Signer: "Google LLC"}
	if v, ok := c.Blocked(image, 0, &google); !ok || !v.HighAlert || v.Tier != config.TierCritical {
		t.Fatalf("not on high alert: %+v", v)
	}
	if _, ok := c.Blocked(image, 0, &provenance.Result{Signed: true, Valid: true, Signer: "Someone Else"}); ok {
		t.Error("another publisher's program at that path on high alert")
	}
	if _, ok := c.Blocked(image, 0, nil); ok {
		t.Error("matched before its signature was known")
	}
	timeNow = func() time.Time { return now.Add(8 * 24 * time.Hour) }
	if _, ok := c.Blocked(image, 0, &google); ok {
		t.Error("high alert didn't end")
	}
	// The system's own (never frozen): only told about.
	timeNow = func() time.Time { return now }
	c.Blocklist[0].Watch = true
	if v, _ := c.Blocked(image, 0, &google); !v.NoStop || v.Tier != config.TierCritical {
		t.Errorf("watch %+v", v)
	}
}

// After "Not mine" on grab.sh, the cat (or bash, powershell.exe) it used is
// on high alert only for grab.sh: run by it again, from its folder, or
// under the same processes as then. Your own cat, typed at a terminal, is
// judged as usual (desktop-round-6: it became a top-level catch for a
// week). Where the chain can't be looked at, the high alert applies.
func TestHighAlertNarrowedToTheScript(t *testing.T) {
	sep := string(filepath.Separator)
	root := sep + "home" + sep + "sam"
	cat, shell, term := "/usr/bin/cat", "/usr/bin/bash", "/usr/bin/gnome-terminal-server"
	if runtime.GOOS == "windows" {
		root = `C:\Users\sam`
		cat, shell, term = `C:\Windows\System32\findstr.exe`, `C:\Windows\System32\cmd.exe`, `C:\Windows\explorer.exe`
	}
	script := filepath.Join(root, "Downloads", "grab.sh")
	entry := config.BlockEntry{Path: cat, Until: time.Now().Add(7 * 24 * time.Hour), AlertID: "20261209-200000-aaaa",
		Script: script, Chain: []config.ChainProc{{PID: 40, Start: 4000}}}
	type proc struct {
		image, cmd string
		start      int64
	}
	for _, c := range []struct {
		name  string
		self  string // its command line
		chain map[uint32]proc
		order []uint32
		want  bool
	}{
		{"typed at a terminal", "cat " + filepath.Join(root, "Desktop", "passwords.txt"),
			map[uint32]proc{20: {shell, "bash", 2000}, 10: {term, "", 1000}}, []uint32{20, 10}, false},
		{"run by the script again", "cat " + filepath.Join(root, "Desktop", "passwords.txt"),
			map[uint32]proc{30: {shell, "bash grab.sh", 3000}, 20: {shell, "bash", 2000}}, []uint32{30, 20}, true},
		{"run by the script, by its whole path", "cat x",
			map[uint32]proc{30: {shell, "bash " + script, 3000}}, []uint32{30}, true},
		{"run by another script from its folder", "cat x",
			map[uint32]proc{30: {shell, "bash " + filepath.Join(root, "Downloads", "grab2.sh"), 3000}}, []uint32{30}, true},
		{"under the same processes as then", "cat x",
			map[uint32]proc{40: {shell, "bash", 4000}}, []uint32{40}, true},
		{"a later process with that PID isn't", "cat x",
			map[uint32]proc{40: {shell, "bash", 9999}}, []uint32{40}, false},
		{"a name that only contains it isn't", "cat notgrab.sh.txt",
			map[uint32]proc{20: {shell, "bash", 2000}}, []uint32{20}, false},
	} {
		c := c
		t.Run(c.name, func(t *testing.T) {
			cls := &Classifier{Env: DefaultEnv(), Blocklist: []config.BlockEntry{entry},
				CommandLine: func(pid uint32) string {
					if pid == 99 {
						return c.self
					}
					return c.chain[pid].cmd
				},
				Ancestors: func(pid uint32) []procinfo.Ancestor {
					var out []procinfo.Ancestor
					for _, p := range c.order {
						out = append(out, procinfo.Ancestor{PID: p, Image: c.chain[p].image, CreateTime: c.chain[p].start})
					}
					return out
				}}
			if _, got := cls.Blocked(cat, 99, nil); got != c.want {
				t.Fatalf("on high alert = %v, want %v", got, c.want)
			}
		})
	}
	// Nothing to look at: the high alert applies.
	cls := &Classifier{Env: DefaultEnv(), Blocklist: []config.BlockEntry{entry}}
	if _, ok := cls.Blocked(cat, 99, nil); !ok {
		t.Fatal("no way to look at the chain: high alert must apply")
	}
	if _, ok := (&Classifier{Env: DefaultEnv(), Blocklist: []config.BlockEntry{entry}, CommandLine: func(uint32) string { return "" },
		Ancestors: func(uint32) []procinfo.Ancestor { return nil }}).Blocked(cat, 0, nil); !ok {
		t.Fatal("no process: high alert must apply")
	}
	// An older entry, not narrowed: whenever it touches a bait.
	entry.Script, entry.Chain = "", nil
	cls = &Classifier{Env: DefaultEnv(), Blocklist: []config.BlockEntry{entry}, CommandLine: func(uint32) string { return "cat x" },
		Ancestors: func(uint32) []procinfo.Ancestor { return nil }}
	if _, ok := cls.Blocked(cat, 99, nil); !ok {
		t.Fatal("an entry with no script stopped applying")
	}
}
