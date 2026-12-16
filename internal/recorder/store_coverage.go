package recorder

import (
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// WatchesStores reports whether any enabled feature calls for store watches.
// The flight recorder switch alone doesn't decide this.
func WatchesStores(cfg *config.Config) bool {
	return cfg != nil && (!cfg.NoRecorder ||
		cfg.RealDataLevel() != config.RealDataOff ||
		len(cfg.Untrusted) > 0)
}

const MaxCoverageApps = 256

var coverageID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

type appKind struct{ app, kind string }

// StoreCatalog contains only static catalog identities for real stores.
type StoreCatalog struct {
	variants map[appKind]string
	names    map[appKind]string
}

func CoverageCatalog() StoreCatalog {
	c := StoreCatalog{make(map[appKind]string), make(map[appKind]string)}
	for _, r := range baits.AppRules() {
		if !coverageID.MatchString(r.App) || strings.Contains(r.App, "-acct-") {
			continue
		}
		// Some catalog labels include a conventional path in parentheses.
		name, _, _ := strings.Cut(r.Name, " (")
		if name == "" || len(name) > 96 || strings.ContainsAny(name, "/\\\r\n") {
			continue
		}
		add := func(kind string) {
			c.names[appKind{r.App, kind}] = name
			for _, id := range r.Variants {
				c.variants[appKind{id, kind}] = r.App
			}
		}
		switch r.Behavior {
		case "browser", "wallet", "session":
			add(r.Behavior)
		case "passwords", "developer":
			add(baits.StoreKeys)
		case "recorded":
			add(baits.StoreApp)
		}
	}
	return c
}

// Name validates a saved app and kind against this build's catalog.
func (c StoreCatalog) Name(app, kind string) string { return c.names[appKind{app, kind}] }

// StoreCheck folds one sync's results before the account or profile is
// forgotten. Several roots can share one recorder ID, even in one account.
type StoreCheck struct {
	catalog StoreCatalog
	apps    map[string]config.RealAppCoverage
	checked bool
	invalid bool
}

func NewStoreCheck() *StoreCheck {
	return &StoreCheck{catalog: CoverageCatalog(), apps: make(map[string]config.RealAppCoverage)}
}

// Observe takes the same real-file count and watch outcome as syncRecorder.
// A failed watch means coverage wasn't confirmed for the whole store.
func (c *StoreCheck) Observe(id, kind string, real int, watched bool) {
	c.checked = true
	if real <= 0 || c.invalid {
		return
	}
	app := c.catalog.variants[appKind{config.CatalogBaitID(id), kind}]
	prev, seen := c.apps[app]
	if app == "" || seen && prev.Kind != kind || !seen && len(c.apps) >= MaxCoverageApps {
		// Dropping an unrecognized or excess result could imply full coverage.
		c.invalid = true
		return
	}
	state := "unwatched"
	if watched {
		state = "watched"
	}
	if seen && prev.State != state {
		state = "partial"
	}
	c.apps[app] = config.RealAppCoverage{App: app, Kind: kind, State: state}
}

func (c *StoreCheck) Snapshot(at time.Time) *config.RealCoverage {
	out := &config.RealCoverage{CheckedAt: at.UTC()}
	if !c.checked || c.invalid {
		return out
	}
	out.Apps = make([]config.RealAppCoverage, 0, len(c.apps))
	for _, a := range c.apps {
		out.Apps = append(out.Apps, a)
	}
	sort.Slice(out.Apps, func(i, j int) bool { return out.Apps[i].App < out.Apps[j].App })
	return out
}
