package engine

import (
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

func dataLevelFor(cfg *config.Config, store *detect.RealStore) string {
	level := cfg.RealDataLevel()
	if level == config.RealDataOff || len(cfg.RuleOverrides) == 0 || store == nil || store.Dev != "" {
		return level
	}
	behavior := store.Kind
	if !Guarded(baits.Store{ID: store.ID, Kind: store.Kind}) {
		return level
	}
	if store.Kind == baits.StoreWallet && store.In != "" {
		behavior = "addon"
	} else if store.Kind == baits.StoreKeys {
		behavior = "passwords"
	}
	choice := cfg.RuleOverrides[baits.RuleApp(store.ID)+"."+behavior]
	if choice == config.RealDataStandard || choice == config.RealDataEvery {
		return choice
	}
	return level
}

// Only the ordinary bait response can change. All hard safety exclusions,
// tests, strong signals and independent traps keep their existing policy.
func baitActionsFor(cfg *config.Config, id string, t config.Tier) []config.Action {
	acts := cfg.ActionsFor(t)
	if len(cfg.RuleOverrides) == 0 {
		return acts
	}
	app := baits.RuleApp(id)
	switch t {
	case config.TierWarn:
		switch cfg.RuleOverrides[app+".warning"] {
		case "notify":
			return nil
		case "freeze":
			if config.Has(cfg.ActionsFor(config.TierCritical), config.ActionFreeze) && !config.Has(acts, config.ActionFreeze) {
				return append(append([]config.Action(nil), acts...), config.ActionFreeze)
			}
		}
	case config.TierCritical:
		if cfg.RuleOverrides[app+".critical"] == "online" {
			return without(acts, config.ActionIsolate, config.ActionDisableAdapters)
		}
	}
	return acts
}
