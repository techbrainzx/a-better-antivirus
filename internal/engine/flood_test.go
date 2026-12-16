package engine

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

// A flood of bait opens (NoteFlood) makes critical a reader that would only
// have been warned about, and nothing the person runs at a terminal, a
// coding agent, a rule of theirs, or a program the system vouches for in its
// role.
func TestFloodMakesAnUnvouchedReaderCritical(t *testing.T) {
	warn := classify.Verdict{Tier: config.TierWarn}
	for _, c := range []struct {
		name string
		v    classify.Verdict
		want bool
	}{
		{"started in the background, reads whatever it's told", warn, true},
		{"typed at a terminal", classify.Verdict{Tier: config.TierWarn, Typed: true}, false},
		{"a coding agent at work", classify.Verdict{Tier: config.TierWarn, Agent: "Claude Code"}, false},
		{"a coding agent's tool", classify.Verdict{Tier: config.TierWarn, NoStop: true}, false},
		{"allowed by a rule of yours", classify.Verdict{Tier: config.TierWarn, ByRule: true}, false},
		{"an installed program, a backup tool, an indexer", classify.Verdict{Tier: config.TierInfo}, false},
		{"desktop search", classify.Verdict{Tier: config.TierInfo, Ignored: true, Builtin: true}, false},
		{"the browser you're using", classify.Verdict{Tier: config.TierWarn, Host: true, KeepRunning: true}, false},
		{"already critical", classify.Verdict{Tier: config.TierCritical}, false},
	} {
		if got := floodHostile(c.v); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// A known mod whose own file came with the change is a warning in the
// mod's words, never critical, and says what to do if it was you.
func TestInjectVerdictNewMod(t *testing.T) {
	v := injectVerdict(&detect.Inject{Client: "Discord", Loads: []string{`C:\x\betterdiscord.asar`}, NewMod: "BetterDiscord"}, `C:\x\setup.exe`, `C:\d\index.js`)
	if v.Tier != config.TierWarn || !strings.Contains(v.Reasons[0], "BetterDiscord's own file was put there at the same time") || !strings.Contains(v.Reasons[1], "It's mine") {
		t.Fatalf("%s %q", v.Tier, v.Reasons)
	}
}
