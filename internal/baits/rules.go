package baits

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// AppRule is a setting for a protected target, independent of the program
// doing the reading. It never grants trust, even to the named application.
type AppRule struct {
	App        string   `json:"app"`
	Name       string   `json:"name"`
	Behavior   string   `json:"behavior"`
	Choice     string   `json:"choice,omitempty"`
	Fixed      bool     `json:"fixed,omitempty"`
	Variants   []string `json:"variants,omitempty"` // static IDs only, never account IDs or paths
	Extensions []string `json:"extensions,omitempty"`
	Requires   []string `json:"requires,omitempty"`
	Available  []string `json:"available,omitempty"` // choices that change the current global response
}

// RuleApp groups the extra profile, first profile and package variants.
// An account suffix belongs to the bait, not to a machine-wide preference.
func RuleApp(id string) string {
	id = config.CatalogBaitID(AppID(id))
	id = strings.TrimSuffix(strings.TrimSuffix(id, "-profile"), "-first")
	switch id {
	case "firefox-xdg", "firefox-flatpak", "firefox-flatpak-xdg", "firefox-snap":
		return "firefox"
	case "chromium-snap":
		return "chromium"
	case "aws-keys":
		return "aws"
	case "gcloud-keys":
		return "gcloud"
	case "git-store":
		return "git-credentials"
	case "credman-local":
		return "credman"
	}
	return id
}

// devKinds are the developer secrets' kinds, by store ID (the bait places
// file's stores, and the decoys whose folder is the real thing when the
// app is used): two stores of one kind are one kind.
var devKinds = map[string]string{
	"ssh": "ssh",
	"aws": "aws", "aws-keys": "aws",
	"gcloud": "gcloud", "gcloud-keys": "gcloud",
	"azure-keys":    "azure",
	"kube-config":   "kube",
	"docker-config": "docker",
	// (Three registries, three kinds: npm's, PyPI's and Cargo's tokens are
	// three stores and three owners; re-check 4.)
	"npm-token": "npm", "pypi-token": "pypi", "cargo-token": "cargo",
	"git-credentials": "git", "git-store": "git",
	"gnupg-keys": "gpg",
}

// DeveloperKind groups real stores for the burst detector, including package variants.
func DeveloperKind(id string) string { return devKinds[AppID(id)] }

// SystemStore identifies the only key stores eligible for per-read checks.
func SystemStore(id string) bool {
	switch config.CatalogBaitID(id) {
	case "credman", "credman-local", "keychain", "keyring":
		return true
	}
	return false
}

// AppRules builds from static patterns once per loaded catalog. Never resolve
// folders or look for installed programs while refreshing Settings.
func AppRules() []AppRule {
	out := slices.Clone(ruleCatalog())
	for i := range out {
		out[i].Variants = slices.Clone(out[i].Variants)
		out[i].Extensions = slices.Clone(out[i].Extensions)
		out[i].Requires = slices.Clone(out[i].Requires)
	}
	return out
}

// ruleCatalog is read-only. Validation needn't copy UI labels or options.
func ruleCatalog() []AppRule {
	sys := inUse
	if sys == nil {
		return nil
	}
	sys.rulesOnce.Do(func() { sys.rules = sys.appRules() })
	return sys.rules
}

func (sys *systemPlaces) appRules() []AppRule {
	var out []AppRule
	seen := map[string]int{}
	names := map[string]string{}
	add := func(id, name, behavior string) *AppRule {
		app := RuleApp(id)
		key := app + "." + behavior
		if names[app] == "" {
			names[app] = strings.TrimPrefix(name, "your ")
		}
		if _, after, ok := strings.Cut(name, " inside your "); ok && !strings.Contains(after, " (") {
			names[app] = after
		}
		i, ok := seen[key]
		if !ok {
			i = len(out)
			seen[key] = i
			r := AppRule{App: app, Behavior: behavior}
			r.Fixed = len(r.values()) == 0
			out = append(out, r)
		}
		r := &out[i]
		r.Variants = appendNew(r.Variants, id)
		return r
	}
	data := func(id, name, kind string, files []string) {
		behavior := "recorded"
		switch kind {
		case StoreBrowser:
			behavior = "browser"
			if extensions := sys.ruleExtensions(files); len(extensions) > 0 {
				r := add(id, name, "addon")
				r.Extensions = appendNew(r.Extensions, extensions...)
				slices.Sort(r.Extensions)
			}
		case StoreSession, StoreWallet:
			behavior = kind
		case StoreKeys:
			if SystemStore(id) {
				behavior = "passwords"
			} else if DeveloperKind(id) != "" {
				behavior = "developer"
			}
		}
		add(id, name, behavior)
	}
	for _, b := range sys.baits {
		s := sys.spec(b)
		add(s.ID, s.Name, "warning")
		add(s.ID, s.Name, "critical")
		if len(s.RequiresAny) != 0 {
			add(s.ID, s.Name, "requires").Requires = s.RequiresAny
		}
		if s.SharedSDK {
			add(s.ID, s.Name, "sdk")
		}
		for _, f := range b.files {
			if f.maker == "password-list" || f.maker == "aws-credentials" {
				add(s.ID, s.Name, "canary")
				break
			}
		}
		if strings.HasPrefix(s.ID, "discord-") || s.ID == "discord" {
			add(s.ID, s.Name, "client")
		}
		switch {
		case s.Inside != nil:
			files := sys.chromium
			if s.profilesFile() == firefoxIndex {
				files = sys.firefox
			}
			data(s.ID, s.Name, StoreBrowser, files)
		case s.Root != nil && s.Kind != KindFile:
			kind := storeKind(s)
			if kind == StoreBrowser {
				files := sys.chromium
				if strings.Contains(strings.ToLower(s.Name), "firefox") {
					files = sys.firefox
				}
				data(s.ID, s.Name, kind, files)
			} else if slices.ContainsFunc(b.files, func(f filePlace) bool { return f.audit }) {
				data(s.ID, s.Name, kind, nil)
			}
		}
	}
	for _, s := range sys.stores {
		files := s.match
		if sys.goos == "windows" && strings.HasSuffix(s.id, "@store") && len(files) == 1 && files[0] == "{chromium}" {
			files = sys.chromium
		}
		data(s.id, s.name, s.kind, files)
	}
	for _, w := range sys.wallets {
		add(w.id, w.name, "integrity")
	}
	for i := range out {
		out[i].Name = names[out[i].App]
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].App < out[j].App })
	return out
}

// A browser can only have an extension rule if its real store watches
// recognized extension patterns. Safari, for instance, has neither set.
func (sys *systemPlaces) ruleExtensions(files []string) []string {
	var names []string
	if len(firefoxProfilePatterns(files, sys.firefox)) > 0 {
		for _, n := range sys.ffAddons {
			names = appendNew(names, n)
		}
	}
	for _, p := range sys.chromium {
		if slices.Contains(files, p) {
			if id := chromiumWalletID(p); id != "" {
				names = appendNew(names, sys.walletName(id))
			}
		}
	}
	return names
}

func (r AppRule) Key() string { return r.App + "." + r.Behavior }

func (r AppRule) values() []string {
	switch r.Behavior {
	case "warning":
		return []string{"notify", "freeze"}
	case "critical":
		return []string{"online"}
	case "browser", "addon", "wallet", "session", "passwords":
		return []string{config.RealDataStandard, config.RealDataEvery}
	}
	return nil
}

func (r AppRule) accepts(v string) bool {
	values := r.values()
	return !r.Fixed && len(values) > 0 && (v == "default" || slices.Contains(values, v))
}

// ForConfig keeps saved overrides visible (and resettable) across preset
// changes. A stale override can't create a control on a fixed policy.
func (r AppRule) ForConfig(cfg *config.Config) AppRule {
	r.Available = nil
	r.Choice = ""
	if v := cfg.RuleOverrides[r.Key()]; v != "" && v != "default" && r.accepts(v) {
		r.Choice = v
	}
	if r.Fixed {
		return r
	}
	warn, critical := cfg.ActionsFor(config.TierWarn), cfg.ActionsFor(config.TierCritical)
	for _, v := range r.values() {
		valid := false
		switch v {
		case "notify":
			valid = len(warn) > 0
		case "freeze":
			valid = config.Has(critical, config.ActionFreeze) && !config.Has(warn, config.ActionFreeze)
		case "online":
			valid = config.Has(critical, config.ActionIsolate) || config.Has(critical, config.ActionDisableAdapters)
		default:
			valid = cfg.RealDataLevel() != config.RealDataOff && cfg.RealDataLevel() != v
		}
		if valid {
			r.Available = append(r.Available, v)
		}
	}
	return r
}

// SetActiveAppRule rechecks prerequisites against the saved settings at
// write time. SetAppRule also serves structural validation before elevation.
func SetActiveAppRule(cfg *config.Config, key, value string) error {
	return setRule(cfg, key, value, true)
}

// SetAppRule validates against this build's catalog on both sides of the
// bridge. Resets remove the saved choice so future defaults still apply.
func SetAppRule(cfg *config.Config, key, value string) error {
	return setRule(cfg, key, value, false)
}

func setRule(cfg *config.Config, key, value string, active bool) error {
	if key == "all" && value == "default" {
		cfg.RuleOverrides = nil
		return nil
	}
	for _, r := range ruleCatalog() {
		if key == r.App && value == "default" {
			for k := range cfg.RuleOverrides {
				if strings.HasPrefix(k, key+".") {
					delete(cfg.RuleOverrides, k)
				}
			}
			return nil
		}
		if key == r.Key() && r.accepts(value) {
			if value == "default" {
				delete(cfg.RuleOverrides, key)
				return nil
			}
			if active && !slices.Contains(r.ForConfig(cfg).Available, value) {
				return fmt.Errorf("this choice does not change your current protection settings")
			}
			if cfg.RuleOverrides == nil {
				cfg.RuleOverrides = make(map[string]string)
			}
			cfg.RuleOverrides[key] = value
			return nil
		}
	}
	return fmt.Errorf("unknown app rule or choice")
}
