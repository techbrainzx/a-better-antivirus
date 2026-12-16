package service

import (
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
)

// A browser installed after ABA. Setup plants a fake profile inside each
// browser you use (the default ones); a browser that wasn't there got none,
// and nothing planted one later. Now every health check (every 5 minutes)
// keeps a list of the default fake profiles whose browser isn't here
// (State.Awaiting), and plants one as soon as its browser is: its program
// and the data it has made, what setup asks too. It goes in the way `aba
// bait add` puts it (install.AddCatalogBait): a profile folder the browser
// isn't using, never over a file that's there. A fake profile you didn't
// want (unticked at setup, or removed) is never on the list: only one whose
// browser was missing at the first check (the list is made once, then only
// shrinks). When nothing changed, a check costs a few file
// lookups per browser on the list, and writes nothing.

// awaitBrowsers updates st's list against cfg's chosen baits and the
// browsers here now. It returns the fake profiles whose browser has arrived,
// and whether the list changed.
func awaitBrowsers(st *config.State, cfg *config.Config, here func(baits.Spec) bool, now time.Time) (arrived []string, changed bool) {
	chosen := map[string]bool{}
	for _, b := range cfg.Baits {
		chosen[b.ID] = true
	}
	for id := range st.Awaiting {
		if spec, ok := baits.ByID(id); chosen[id] || st.Baits[id] != nil || !ok || spec.Inside == nil {
			delete(st.Awaiting, id)
			changed = true
		}
	}
	for _, spec := range baits.Catalog {
		if spec.Inside == nil || !spec.Default || chosen[spec.ID] || st.Baits[spec.ID] != nil {
			continue
		}
		h := here(spec)
		if _, waiting := st.Awaiting[spec.ID]; waiting {
			if h {
				arrived = append(arrived, spec.ID)
			}
			continue
		}
		if !h && !st.AwaitingSet {
			if st.Awaiting == nil {
				st.Awaiting = map[string]time.Time{}
			}
			st.Awaiting[spec.ID] = now
		}
	}
	if !st.AwaitingSet {
		st.AwaitingSet, changed = true, true
	}
	if len(st.Awaiting) == 0 && st.Awaiting != nil {
		st.Awaiting = nil
	}
	return arrived, changed
}

// plantLateBrowsers is the health check's part: it reports whether it
// planted any (the configuration and the baits were reloaded).
func (s *server) plantLateBrowsers() bool {
	plantingWaiting.Lock() // (one planting at a time: see plantWaiting)
	defer plantingWaiting.Unlock()
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	if cfg == nil || !cfg.Protects(cfg.User.SID) || !baits.PlacesLoaded() {
		return false
	}
	st, err := config.LoadState()
	if err != nil || st.Accounts[cfg.User.SID].Skipped != "" {
		return false
	}
	here := func(sp baits.Spec) bool { return baits.BrowserHere(sp, cfg.User) }
	arrived, changed := awaitBrowsers(st, cfg, here, time.Now())
	if !changed && len(arrived) == 0 {
		return false // (nothing written)
	}
	var planted []string
	if len(arrived) > 0 {
		fresh, err := config.LoadConfig()
		if err != nil {
			return false
		}
		for _, id := range arrived {
			if err := install.AddCatalogBait(fresh, id); err != nil {
				s.log.Printf("a browser arrived, but its fake profile %s wasn't planted: %v", id, err)
				continue
			}
			planted = append(planted, id)
		}
		if len(planted) > 0 {
			if _, err := install.SyncBaits(fresh); err != nil {
				s.log.Printf("planting the fake profiles of browsers installed since: %v", err)
			}
		}
	}
	config.UpdateState(func(cur *config.State) error {
		awaitBrowsers(cur, cfgNow(cfg), here, time.Now())
		for _, id := range arrived {
			delete(cur.Awaiting, id) // (planted, or refused: said in the log, not tried every check)
		}
		if len(cur.Awaiting) == 0 {
			cur.Awaiting = nil
		}
		return nil
	})
	if len(planted) == 0 {
		return false
	}
	s.log.Printf("browsers installed since setup: planted their fake profiles (%s)", strings.Join(planted, ", "))
	if err := s.reload(); err != nil {
		s.log.Printf("reload after planting fake profiles: %v", err)
	}
	return true
}

// cfgNow: the configuration as saved now (a bait added since), or cfg.
func cfgNow(cfg *config.Config) *config.Config {
	if c, err := config.LoadConfig(); err == nil {
		return c
	}
	return cfg
}
