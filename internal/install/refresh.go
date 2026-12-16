package install

import (
	"fmt"
	"sort"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/people"
)

// RefreshDecoys plants again, with fresh fake content of today's kind, the
// baits ABA planted with older content (BaitState.Content below
// baits.ContentRev: the decoys that name servers, from before they named
// the fake person's made-up ones). After an update, once (the service).
//
// Only what Replant would plant again: a bait whose every file ABA made
// and that is still exactly as ABA left it (baits.Replantable: never a file
// of yours, never one something rewrote or you edited, never a retired
// decoy, so never a real app's store). A bait that lives inside one (a
// wallet in a fake browser) goes with it, or neither does. The same fake
// person, the same names. Left: why each one stayed as it is.
//
// The caller lets go of the guards on the old files first and arms them
// again after (the service: guard(nil), then reload).
func RefreshDecoys(cfg *config.Config) (refreshed, left []string, err error) {
	if err := placesErr(); err != nil {
		return nil, nil, err
	}
	sec, err := config.LoadSecrets()
	if err != nil {
		sec = &config.Secrets{}
	}
	err = config.UpdateState(func(st *config.State) error {
		people.FillOwners(st, cfg.User)
		refreshed, left = refreshIn(st, cfg, sec)
		return nil
	})
	return refreshed, left, err
}

// refreshIn is RefreshDecoys' work on st (saved by the caller).
func refreshIn(st *config.State, cfg *config.Config, sec *config.Secrets) (refreshed, left []string) {
	gone, left, tried := takeStale(st, cfg)
	if !tried {
		return nil, left
	}
	r := syncBaitsIn(st, cfg, sec)
	for _, x := range gone {
		if bs := st.Baits[x]; bs != nil && bs.Status == "ok" {
			refreshed = append(refreshed, x)
		} else {
			left = append(left, x+": taken away but not planted again yet (the health check tries again)")
		}
	}
	left = append(left, r.errs...)
	return refreshed, left
}

// staleIDs: the listed baits on st's record planted with older content.
func staleIDs(st *config.State, cfg *config.Config) []string {
	listed := map[string]bool{}
	for _, b := range cfg.Baits {
		listed[b.ID] = true
	}
	var stale []string
	for id, bs := range st.Baits {
		if bs != nil && listed[id] && bs.Status != "retired" && bs.Content < baits.ContentRev(id) {
			stale = append(stale, id)
		}
	}
	sort.Strings(stale)
	return stale
}

// accountStale: another account (sid) has a decoy ABA planted with older
// content that is still exactly as ABA left it, so the account check plants
// it again (see syncProfile). One the person changed never counts, so it
// isn't looked at again and again.
func accountStale(st *config.State, sid string) bool {
	for key, bs := range st.Baits {
		if bs == nil || bs.Owner != sid || key != config.AccountBaitID(sid, bs.ID) {
			continue
		}
		if bs.Status != "retired" && bs.Content < baits.ContentRev(bs.ID) && baits.Replantable(bs) == "" {
			return true
		}
	}
	return false
}

// takeStale takes away, from disk and from st, the stale baits that can be
// planted again (and what lives inside them); the caller's sync plants
// them again. Left: why each other one stayed as it is. Tried: something
// was taken away, or partly (the sync puts it back).
func takeStale(st *config.State, cfg *config.Config) (gone, left []string, tried bool) {
	stale := staleIDs(st, cfg)
	taken := map[string]bool{}
	var order []string
	for _, id := range stale {
		if taken[id] {
			continue
		}
		bs := st.Baits[id]
		if why := baits.Replantable(bs); why != "" {
			left = append(left, id+": "+why)
			continue
		}
		// What lives inside it goes with it (as Replant does).
		group, why := []string{}, ""
		for oid, obs := range st.Baits {
			spec, ok := baits.ByID(oid)
			if oid == id || !ok || len(spec.RequiresAny) == 0 || obs.Status == "retired" || len(obs.Files) == 0 {
				continue
			}
			for _, d := range bs.CreatedDirs {
				if paths.Under(obs.Files[0].Path, d) {
					if w := baits.Replantable(obs); w != "" {
						why = oid + ", which lives inside it: " + w
					}
					group = append(group, oid)
					break
				}
			}
		}
		if why != "" {
			left = append(left, id+": "+why)
			continue
		}
		sort.Strings(group)
		for _, x := range append(group, id) {
			if !taken[x] {
				taken[x] = true
				order = append(order, x)
			}
		}
	}
	for _, x := range order {
		tried = true
		if err := baits.Remove(st.Baits[x], st.OwnerOf(st.Baits[x], cfg.User)); err != nil {
			// What came off stays off the record's files (Remove keeps only
			// what's still there); the sync below puts the bait back.
			left = append(left, fmt.Sprintf("%s: couldn't take it away to plant it again (%v)", x, err))
			continue
		}
		gone = append(gone, x)
		delete(st.Baits, x)
	}
	return gone, left, tried
}
