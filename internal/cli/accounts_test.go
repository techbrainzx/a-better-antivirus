package cli

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestAccountChoicesAndSafeTest(t *testing.T) {
	cfg := &config.Config{User: config.UserInfo{SID: "A"}}
	st := config.NewState()
	st.Accounts = map[string]config.Account{"A": {Name: "Alex"}, "B": {Name: "Sam"}, "C": {Name: "Shared", Skipped: "shared"}}
	for _, id := range []string{"A", "B", config.AccountID("C"), "0123456789abcdef", "--yes", ""} {
		if _, err := setAccount(cfg, st, id, false); err == nil {
			t.Fatal("accepted", id)
		}
	}
	if _, err := setAccount(cfg, st, config.AccountID("B"), false); err != nil || cfg.Protects("B") || !cfg.Protects("A") || !cfg.Protects("new") {
		t.Fatal("opt-out not isolated")
	}
	if _, err := setAccount(cfg, st, config.AccountID("B"), true); err != nil || !cfg.Protects("B") {
		t.Fatal("opt-in failed")
	}
	st.Baits["desktop-passwords"] = &config.BaitState{Owner: "A", Files: []config.BaitFile{{Path: "alex", Audit: true}}}
	st.Baits[config.AccountBaitID("B", "home-passwords")] = &config.BaitState{Owner: "B", Files: []config.BaitFile{{Path: "skip"}, {Path: "sam", Audit: true}}}
	if testBait(st, "B") != "sam" || testBait(st, "A") != "alex" {
		t.Fatal("the active session should use its own audited file")
	}
}
