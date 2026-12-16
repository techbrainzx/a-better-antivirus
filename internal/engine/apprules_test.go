package engine

import (
	"slices"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

func TestAppRuleRealRead(t *testing.T) {
	for i, tc := range []struct {
		level, choice string
		frozen        bool
	}{
		// (Round 2, docs/typed-and-budget.md: the standard level acts on a
		// program nobody vouches for at its first read of a login store
		// too; only "off" leaves it alone.)
		{"standard", "every", true}, {"every", "standard", true}, {"off", "every", false}, {"standard", "default", true},
	} {
		e, ops, cfg := realLevel(t, tc.level)
		pid := uint32(425701 + i)
		ops.images[pid] = downloaded()
		if err := baits.SetAppRule(cfg, "chrome.browser", tc.choice); err != nil {
			t.Fatal(err)
		}
		e.Configure(cfg, config.NewState())
		e.HandleRealRead(chromeRead(t, pid, ops.images[pid]))
		if ops.frozen(pid) != tc.frozen {
			t.Errorf("%+v: %v", tc, ops.calls)
		}
		for _, st := range []*detect.RealStore{{ID: "chrome-profile", Kind: "wallet", In: "Chrome"}, {ID: "firefox-profile", Kind: "browser"}, {ID: "ssh", Kind: "keys", Dev: "ssh"}} {
			if dataLevelFor(cfg, st) != tc.level {
				t.Errorf("%s affected %+v", tc.choice, st)
			}
		}
	}
}

func TestAppRuleBaitActions(t *testing.T) {
	cfg := config.Default()
	cfg.RuleOverrides = map[string]string{"chrome.warning": "freeze", "chrome.critical": "online"}
	cfg.Responses[config.TierCritical] = []config.Action{config.ActionFreeze, config.ActionIsolate, config.ActionBlockProgram}
	if !config.Has(baitActionsFor(cfg, "chrome-first", config.TierWarn), config.ActionFreeze) {
		t.Fatal("no extra freeze")
	}
	if len(baitActionsFor(cfg, "firefox", config.TierWarn)) != 0 {
		t.Fatal("leaked to other app")
	}
	acts := baitActionsFor(cfg, "chrome-profile", config.TierCritical)
	if config.Has(acts, config.ActionIsolate) || !config.Has(acts, config.ActionBlockProgram) || !config.Has(acts, config.ActionFreeze) || len(cfg.ActionsFor(config.TierCritical)) != 3 {
		t.Fatal(acts)
	}
	cfg.Responses = map[config.Tier][]config.Action{}
	if len(baitActionsFor(cfg, "chrome-profile", config.TierWarn)) != 0 {
		t.Fatal("overrode alert only")
	}
}

// Walk the same rows Settings offers, through both the choices validator and
// the actual decision functions. No stores are opened or actions performed.
func TestAppRuleEveryOfferedChoiceChangesTheDecision(t *testing.T) {
	seen := map[string]bool{}
	for _, preset := range []string{"alert", "balanced", "strict"} {
		for _, level := range []string{"off", "standard", "every"} {
			cfg := config.Default()
			if err := cfg.ApplyPreset(preset); err != nil {
				t.Fatal(err)
			}
			cfg.SetRealDataLevel(level)
			for _, row := range baits.AppRules() {
				for _, v := range row.ForConfig(cfg).Available {
					seen[row.Behavior] = true
					if row.Fixed {
						t.Fatal("fixed row with actions", row)
					}
					if err := baits.SetActiveAppRule(cfg, row.Key(), v); err != nil {
						t.Fatal(err)
					}
					for _, variant := range row.Variants {
						id := config.AccountBaitID("other", variant)
						switch row.Behavior {
						case "warning", "critical":
							tier := config.TierWarn
							if row.Behavior == "critical" {
								tier = config.TierCritical
							}
							if slices.Equal(baitActionsFor(cfg, id, tier), cfg.ActionsFor(tier)) {
								t.Errorf("%s %s has no effect on %s", row.Key(), v, variant)
							}
						default:
							store := detect.RealStore{ID: id, Kind: row.Behavior}
							switch row.Behavior {
							case "passwords":
								store.Kind = baits.StoreKeys
							case "addon":
								store.Kind, store.In = baits.StoreWallet, row.Name
							}
							if dataLevelFor(cfg, &store) != v || v == level {
								t.Errorf("%s %s has no effect on %s", row.Key(), v, variant)
							}
						}
					}
					delete(cfg.RuleOverrides, row.Key())
				}
			}
		}
	}
	if len(seen) != 7 {
		t.Fatalf("missing categories %v", seen)
	}
}

func TestAppRuleExtensionIsolationAndFixedStores(t *testing.T) {
	cfg := config.Default()
	cfg.RuleOverrides = map[string]string{"chrome.addon": "every", "ssh.keys": "every", "filezilla.app": "every", "ssh.developer": "every", "chrome.critical": "online"}
	store := baits.Store{ID: config.AccountBaitID("other", "chrome-profile@store"), Kind: baits.StoreBrowser, Name: "your Chrome"}
	ordinary, first := RealStoreOf(store, "/fixture/Default/Login Data")
	for id, wallet := range walletAddons(t) {
		ext, extFirst := RealStoreOf(store, "/fixture/Default/Local Extension Settings/"+id+"/x")
		if extFirst == first || dataLevelFor(cfg, &ext) != "every" || dataLevelFor(cfg, &ordinary) != "standard" {
			t.Errorf("incorrect separation for %s", wallet)
		}
	}
	for _, st := range []detect.RealStore{{ID: "filezilla", Kind: baits.StoreApp}, {ID: "ssh", Kind: baits.StoreKeys}, {ID: "ssh", Kind: baits.StoreKeys, Dev: "ssh"}} {
		if dataLevelFor(cfg, &st) != "standard" {
			t.Fatal("fixed store accepted an override", st)
		}
	}
	cfg.Responses[config.TierCritical] = []config.Action{config.ActionDisableAdapters, config.ActionBlockProgram, config.ActionFreeze}
	got := baitActionsFor(cfg, store.ID, config.TierCritical)
	if !slices.Equal(got, []config.Action{config.ActionBlockProgram, config.ActionFreeze}) {
		t.Fatal(got)
	}
	if len(keepGoing(got, classify.Verdict{NoStop: true})) != 0 {
		t.Fatal("changed a safety exclusion")
	}
}
