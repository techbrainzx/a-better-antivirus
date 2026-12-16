package install

import (
	"errors"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Uninstalling says which baits it couldn't delete instead of forgetting
// them quietly (issue #102: macOS can refuse their folders to the terminal).
func TestRemovedWords(t *testing.T) {
	if got := removedWords(17, nil, false); got != "17 removed" {
		t.Errorf("all removed: %q", got)
	}
	got := removedWords(16, []string{"Exodus wallet (remove /Users/x/Library/Application Support/Exodus/exodus.wallet/seed.seco: operation not permitted)"}, true)
	for _, w := range []string{"16 removed", "left behind", "Exodus wallet", "seed.seco", "macOS didn't let ABA delete these files", "Finder"} {
		if !strings.Contains(got, w) {
			t.Errorf("%q: no %q", got, w)
		}
	}
	if strings.Contains(removedWords(1, []string{"x (busy)"}, false), "macOS") {
		t.Error("blamed macOS for an ordinary error")
	}
}

// `aba bait hide` saves the choice only for baits that can be hidden: the
// plain text ones in folders you look at, never a file of yours.
func TestChooseHidden(t *testing.T) {
	cfg := &config.Config{Baits: []config.BaitConfig{{ID: "desktop-passwords"}, {ID: "discord"}, {ID: "custom-1a2b3c4d", Path: "/home/u/notes.txt"}}}
	if ch, err := chooseHidden(cfg, "desktop-passwords", true); !ch || err != nil || !cfg.Baits[0].Hidden {
		t.Fatalf("hide: %v %v %+v", ch, err, cfg.Baits[0])
	}
	if ch, err := chooseHidden(cfg, "desktop-passwords", true); ch || err != nil {
		t.Fatalf("hide again: %v %v", ch, err)
	}
	if ch, err := chooseHidden(cfg, "desktop-passwords", false); !ch || err != nil || cfg.Baits[0].Hidden {
		t.Fatalf("show: %v %v %+v", ch, err, cfg.Baits[0])
	}
	for _, id := range []string{"discord", "custom-1a2b3c4d"} {
		if _, err := chooseHidden(cfg, id, true); !errors.Is(err, ErrNotHideable) {
			t.Errorf("%s: %v", id, err)
		}
	}
	if _, err := chooseHidden(cfg, "seed-phrase", true); err == nil || errors.Is(err, ErrNotHideable) {
		t.Errorf("not planted: %v", err)
	}
	for _, b := range cfg.Baits[1:] {
		if b.Hidden {
			t.Errorf("%s hidden", b.ID)
		}
	}
}
