package engine

import (
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// accountRulesLocked builds immutable per-owner views on reload. Unrelated
// events, including machine-wide traps, see only unscoped rules. Filtering
// before classification also covers folder, script and sweep exceptions.
func (e *Engine) accountRulesLocked(cfg *config.Config) {
	e.accountRules = map[string]*classify.Classifier{}
	e.classifier.Ignore = cfg.IgnoreFor("")
	addOwner := func(id string) {
		if !config.ValidAccountID(id) || e.accountRules[id] != nil || e.byAccount[id].SID == "" {
			return
		}
		c := *e.classifier
		c.Ignore = cfg.IgnoreFor(id)
		e.accountRules[id] = &c
	}
	for _, r := range cfg.Ignore {
		addOwner(r.AccountID)
	}
	for _, g := range cfg.TimedTrust {
		addOwner(g.Rule.AccountID)
	}
	for _, g := range cfg.TimedTrust {
		if g.Rule.AccountID == "" {
			e.classifier.TimedTrust = append(e.classifier.TimedTrust, g)
			for _, c := range e.accountRules {
				c.TimedTrust = append(c.TimedTrust, g)
			}
		} else if c := e.accountRules[g.Rule.AccountID]; c != nil {
			c.TimedTrust = append(c.TimedTrust, g)
		}
	}
}

func (e *Engine) classifierLocked(key string) *classify.Classifier {
	if c := e.accountRules[key]; c != nil {
		return c
	}
	return e.classifier
}

// id is the exact indexed bait or store key. Only real stores can have
// an owner without a corresponding bait. Never assign traps to the first user.
func (e *Engine) accountKeyLocked(id string, real bool) string {
	if !real {
		if _, ok := e.baitOwners[id]; !ok {
			return ""
		}
	}
	if key := config.BaitAccountKey(id); key != "" {
		return key
	}
	if sid := e.baitOwners[id]; sid != "" {
		return e.ownerKeys[sid]
	}
	if e.cfg != nil {
		return e.ownerKeys[e.cfg.User.SID]
	}
	return ""
}

func (e *Engine) identifyLocked(hit *alerts.BaitHit, key string) {
	hit.AccountID = key
	if e.multi && key != "" {
		hit.Account = e.byAccount[key].Name
	}
}

// addRealOwnerLocked keeps one hit per protected owner when the real-data
// guard combines several stores in one alert. App names alone can coincide.
func (e *Engine) addRealOwnerLocked(a *alerts.Alert, id, name, path string, at time.Time) bool {
	key := e.accountKeyLocked(id, true)
	if key == "" || len(a.Baits) >= 32 {
		return false
	}
	for _, b := range a.Baits {
		if b.AccountID == key {
			return false
		}
	}
	hit := alerts.BaitHit{ID: RealData, Name: name, Access: "read", Path: path, Time: at}
	e.identifyLocked(&hit, key)
	a.Baits = append(a.Baits, hit)
	return true
}
