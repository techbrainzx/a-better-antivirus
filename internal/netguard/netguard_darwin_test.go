package netguard

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestCountRules(t *testing.T) {
	cases := map[string]struct {
		out  string
		want int
	}{
		// What pfctl prints for ABA's anchor on a Mac it never isolated
		// (macOS 26): the anchor is empty, pfctl exits 0. Not isolated.
		"empty anchor": {"No ALTQ support in kernel\nALTQ related functions disabled\npfctl: DIOCGETRULES: Invalid argument", 0},
		"nothing":      {"", 0},
		"only ALTQ":    {"No ALTQ support in kernel\nALTQ related functions disabled", 0},
		// Isolated: the rules isolationRules writes, as pfctl shows them.
		"isolated": {"No ALTQ support in kernel\nALTQ related functions disabled\n" +
			"pass quick on lo0 all flags S/SA keep state\n" +
			"pass out quick inet proto udp from any port = 68 to any port = 67 keep state\n" +
			"pass in quick inet proto udp from any port = 67 to any port = 68 keep state\n" +
			"pass quick inet6 proto ipv6-icmp all keep state\n" +
			"pass out quick inet6 proto udp from any port = 546 to any port = 547 keep state\n" +
			"block drop quick all", 6},
	}
	for name, c := range cases {
		if got := countRules(c.out); got != c.want {
			t.Errorf("%s: %d rules, want %d", name, got, c.want)
		}
	}
	if isolationRules(nil) == "" || countRules(isolationRules([]string{"1.2.3.4"})) != 7 {
		t.Errorf("isolationRules doesn't read back as rules: %q", isolationRules([]string{"1.2.3.4"}))
	}
}

// A program on the Mac's own system volume is never cut off as a whole: it
// would close the connections of every bash, cat or osascript running,
// yours too (desktop-round-6: blocking /bin/bash for a stealer script
// closed every shell's). It fails before looking for running copies.
func TestBlockProgramRefusesTheMacsOwn(t *testing.T) {
	for _, p := range []string{"/bin/bash", "/bin/zsh", "/bin/cat", "/usr/bin/curl", "/usr/bin/osascript", "/usr/bin/python3",
		"/System/Library/Frameworks/Python.framework/Versions/Current/bin/python3"} {
		if !onSystemVolume(p) {
			t.Errorf("%s: not on the system volume", p)
		}
		if err := BlockProgram(p); err == nil {
			t.Errorf("%s: cut off as a whole", p)
		}
	}
	for _, p := range []string{"/Users/u/Downloads/grab", "/Applications/Some.app/Contents/MacOS/Some", "/opt/homebrew/bin/python3", "/usr/local/bin/x", "/binx/y"} {
		if onSystemVolume(p) {
			t.Errorf("%s: counted as the system volume's", p)
		}
	}
	if did, err := CutProcesses(nil); did || err != nil {
		t.Errorf("CutProcesses(nil) = %v, %v", did, err)
	}
}

// Mac night 2026-12-10: a catch that had already finished (an unsigned
// program that had cat read a bait and quit) was "Cut off." on the card,
// with "Kill it" and "Unfreeze once" offered: nothing was running its file,
// so nothing was cut, and a later start isn't cut by its file on a Mac.
func TestBlockProgramOfNothingRunningCutsNothing(t *testing.T) {
	p := filepath.Join(t.TempDir(), "updater5")
	if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := BlockProgram(p); !errors.Is(err, config.ErrNothingToCut) {
		t.Fatalf("BlockProgram(%s) = %v, want nothing to cut", p, err)
	}
}
