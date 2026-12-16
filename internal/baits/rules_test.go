package baits

import (
	"slices"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestAppRules(t *testing.T) {
	cfg := config.Default()
	seen := map[string]bool{}
	for _, r := range AppRules() {
		if r.Name == "" || seen[r.Key()] {
			t.Fatalf("bad catalog entry %+v", r)
		}
		seen[r.Key()] = true
	}
	if len(seen) < 20 {
		t.Fatalf("missing rules: %d", len(seen))
	}
	for _, pair := range [][2]string{{"chrome.browser", "every"}, {"chrome.addon", "standard"}, {"chrome.warning", "notify"}, {"firefox.critical", "online"}} {
		if err := SetAppRule(cfg, pair[0], pair[1]); err != nil {
			t.Fatalf("%v: %v", pair, err)
		}
	}
	for _, pair := range [][2]string{{"--help", "default"}, {"missing.warning", "freeze"}, {"chrome.browser", "off"}, {"chrome.critical", "notify"}, {"chrome.addon", "freeze"}, {"all", "every"}} {
		if SetAppRule(cfg, pair[0], pair[1]) == nil {
			t.Errorf("accepted %v", pair)
		}
	}
	if RuleApp(config.AccountBaitID("501", "chrome-first")) != "chrome" || RuleApp("firefox-profile@store") != "firefox" {
		t.Error("separate rule for profile variant")
	}
	if SetAppRule(cfg, "chrome.browser", "default") != nil || len(cfg.RuleOverrides) != 3 {
		t.Fatal(cfg.RuleOverrides)
	}
	if SetAppRule(cfg, "chrome", "default") != nil || len(cfg.RuleOverrides) != 1 || cfg.RuleOverrides["firefox.critical"] != "online" {
		t.Fatal(cfg.RuleOverrides)
	}
	if SetAppRule(cfg, "all", "default") != nil || cfg.RuleOverrides != nil {
		t.Fatal(cfg.RuleOverrides)
	}
}

func TestAppRuleCatalogCoverage(t *testing.T) {
	for goos, sys := range inUseFile.systems {
		t.Run(goos, func(t *testing.T) {
			rows := map[string]AppRule{}
			for _, r := range sys.appRules() {
				if r.Name == "" || len(r.Variants) == 0 || rows[r.Key()].App != "" {
					t.Fatalf("bad row %+v", r)
				}
				rows[r.Key()] = r
				for _, id := range r.Variants {
					if RuleApp(config.AccountBaitID("account", id)) != r.App || strings.ContainsAny(id, "/\\") {
						t.Errorf("wrong target %s in %s", id, r.Key())
					}
				}
				if r.Fixed && (r.accepts("default") || r.accepts("every") || r.accepts("freeze")) {
					t.Fatal("fixed row accepted a choice", r)
				}
			}
			check := func(id, behavior string, fixed bool) AppRule {
				t.Helper()
				key := RuleApp(id) + "." + behavior
				r, ok := rows[key]
				if !ok || r.Fixed != fixed || !slices.Contains(r.Variants, id) {
					t.Fatalf("%s missing from %s (fixed %t): %+v", id, key, fixed, r)
				}
				return r
			}
			for _, s := range sys.specs() {
				check(s.ID, "warning", false)
				check(s.ID, "critical", false)
				if s.SharedSDK {
					check(s.ID, "sdk", true)
				}
				if len(s.RequiresAny) > 0 && !slices.Equal(check(s.ID, "requires", true).Requires, s.RequiresAny) {
					t.Fatal("wrong dependency", s.ID)
				}
				if s.Inside != nil || s.Root != nil && s.Category == "Browsers" {
					check(s.ID, "browser", false)
					check(s.ID, "addon", false)
				}
			}
			for _, s := range sys.stores {
				switch s.kind {
				case StoreBrowser:
					check(s.id, "browser", false)
					if s.id != "safari" {
						check(s.id, "addon", false)
					}
				case StoreKeys:
					if SystemStore(s.id) {
						check(s.id, "passwords", false)
					} else {
						check(s.id, "developer", true)
					}
				case StoreSession, StoreWallet:
					check(s.id, s.kind, false)
				default:
					check(s.id, "recorded", true)
				}
			}
			for _, w := range sys.wallets {
				check(w.id, "integrity", true)
			}
			for _, id := range []string{"discord", "discord-canary", "discord-ptb"} {
				check(id, "session", false)
				check(id, "client", true)
			}
			check("filezilla", "recorded", true)
			check("aws", "canary", true)
			check("home-passwords", "canary", true)
			check("exodus", "wallet", false)
			check("ssh", "developer", true)
			for _, key := range []string{"safari.addon", "metamask.wallet", "ssh.passwords", "firefox-flatpak.browser", "filezilla.session", "home-passwords.passwords"} {
				if _, ok := rows[key]; ok {
					t.Error("unsupported", key)
				}
			}
			for _, tc := range []struct {
				id         string
				extensions map[string]string
			}{{"chrome-profile", sys.addons}, {"firefox-profile", sys.ffAddons}, {"librewolf", sys.ffAddons}} {
				r := check(tc.id, "addon", false)
				var want []string
				for _, name := range tc.extensions {
					want = appendNew(want, name)
				}
				slices.Sort(want)
				if !slices.Equal(r.Extensions, want) {
					t.Errorf("%s: got %v want %v", r.Key(), r.Extensions, want)
				}
			}
		})
	}
}

func TestAppRuleCurrentSettingsAndCache(t *testing.T) {
	cfg := config.Default()
	for _, pair := range [][2]string{{"chrome.warning", "notify"}, {"chrome.critical", "online"}, {"chrome.browser", "standard"}, {"ssh.developer", "default"}, {"exodus.integrity", "every"}} {
		if SetActiveAppRule(cfg, pair[0], pair[1]) == nil {
			t.Errorf("allowed ineffective option %v", pair)
		}
	}
	if err := SetActiveAppRule(cfg, "chrome.warning", "freeze"); err != nil {
		t.Fatal(err)
	}
	if err := cfg.ApplyPreset("strict"); err != nil {
		t.Fatal(err)
	}
	if err := SetActiveAppRule(cfg, "chrome.critical", "online"); err != nil {
		t.Fatal(err)
	}
	if err := SetActiveAppRule(cfg, "chrome.warning", "notify"); err != nil {
		t.Fatal(err)
	}
	if err := SetActiveAppRule(cfg, "chrome.addon", "every"); err != nil {
		t.Fatal(err)
	}
	cfg.SetRealDataLevel("off")
	if err := cfg.ApplyPreset("alert"); err != nil {
		t.Fatal(err)
	}
	for _, r := range AppRules() {
		if len(r.ForConfig(cfg).Available) != 0 {
			t.Errorf("unexpected option %s", r.Key())
		}
		if r.ForConfig(cfg).Choice != cfg.RuleOverrides[r.Key()] {
			t.Error("saved value lost", r.Key())
		}
		r.Variants[0] = "mutated"
		if len(r.Extensions) > 0 {
			r.Extensions[0] = "mutated"
		}
	}
	for _, r := range AppRules() {
		if r.Choice != "" || slices.Contains(r.Variants, "mutated") || slices.Contains(r.Extensions, "mutated") {
			t.Fatalf("catalog was mutated: %+v", r)
		}
	}
	if err := SetActiveAppRule(cfg, "chrome", "default"); err != nil || len(cfg.RuleOverrides) != 0 {
		t.Fatalf("reset paused choices: %v, %v", err, cfg.RuleOverrides)
	}
	withNoPlaces(t, func() {
		if len(AppRules()) != 0 {
			t.Fatal("stale catalog")
		}
	})
}
