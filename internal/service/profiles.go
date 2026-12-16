package service

import (
	"strings"
	"sync"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

var moving sync.Mutex

// A fake profile inside a real browser has to stay out of that browser's
// way. A Chromium browser names the profile you add "Profile N", N from how
// many it has ever made, and walks right into a folder of that name: it wipes
// the fake profile and makes the folder a real one (see baits.Crowded,
// baits.TakenOver). So when that count comes near a fake profile's number,
// or the browser has taken its folder all the same, the fake profile is
// planted afresh under a name further out. Quietly: nothing happened that
// you need to act on, and the bait stays.

// profilesToMove lists the fake profiles that are to be moved, and why.
func profilesToMove(cfg *config.Config, st *config.State) map[string]string {
	out := map[string]string{}
	if !cfg.Protects(cfg.User.SID) || st.Accounts[cfg.User.SID].Skipped != "" {
		return out
	}
	for id, bs := range st.Baits {
		if bs.Status == "retired" || (bs.Owner != "" && bs.Owner != cfg.User.SID) {
			continue // (another account has its own profile names below)
		}
		spec, ok := baits.SpecByID(cfg, id)
		if !ok || spec.Inside == nil {
			continue
		}
		switch {
		case baits.Adopted(spec, cfg.User) || baits.TakenOver(spec, cfg.User):
			out[id] = "the browser made its folder a profile of its own"
		case baits.Crowded(spec, cfg.User):
			out[id] = "the browser is about to name a new profile after its folder"
		}
	}
	return out
}

// moveCrowdedProfiles moves every fake profile that's in a browser's way (see
// above). It reports whether it moved any (the configuration and the baits
// were reloaded).
func (s *server) moveCrowdedProfiles(cfg *config.Config) bool {
	if !baits.PlacesLoaded() {
		return false // nothing is moved without the bait places
	}
	moving.Lock() // one at a time: the health check, an alert and a held-open bait can all ask
	defer moving.Unlock()
	if s.mu.Lock(); s.cfg != nil {
		cfg = s.cfg // another move may have just changed it
	}
	s.mu.Unlock()
	st, err := config.LoadState()
	if err != nil {
		return false
	}
	moved := s.moveAccountProfiles(cfg, st)
	return s.moveProfiles(profilesToMove(cfg, st)) || moved
}

// moveProfiles plants the fake profiles ids (id -> why) afresh under new
// names and takes the old ones away. Only what ABA made and that is as it
// made it is removed: a profile the browser made in that folder stays.
func (s *server) moveProfiles(ids map[string]string) bool {
	if len(ids) == 0 {
		return false
	}
	c2, err := config.LoadConfig()
	if err != nil {
		s.log.Printf("moving fake profiles out of the browsers' way: %v", err)
		return false
	}
	if !c2.Protects(c2.User.SID) {
		return false
	}
	if c2.User.Embedded == nil {
		c2.User.Embedded = map[string]string{}
	}
	from := map[string]string{}
	for id := range ids {
		spec, ok := baits.SpecByID(c2, id)
		if !ok || spec.Inside == nil {
			continue
		}
		old := baits.ProfileFolder(c2.User, id)
		name := baits.FreeProfile(spec, c2.User)
		if strings.EqualFold(name, old) {
			continue
		}
		from[id] = old
		c2.User.Embedded[id] = name
	}
	if len(from) == 0 {
		return false
	}
	if err := config.SaveConfig(c2); err != nil {
		s.log.Printf("moving fake profiles out of the browsers' way: %v", err)
		return false
	}
	s.guard(nil) // let go of the files about to be removed; reload re-arms the rest
	config.UpdateState(func(st *config.State) error {
		g := baits.GenFromPersona(st.Persona)
		for id, old := range from {
			bs := st.Baits[id]
			spec, ok := baits.SpecByID(c2, id)
			if bs == nil || bs.Status == "retired" || !ok {
				continue
			}
			if err := baits.Remove(bs, c2.User); err != nil {
				s.log.Printf("moving the fake %s: taking away %s: %v (it stays for now)", bs.Name, old, err)
			}
			nb, err := baits.Create(spec, c2.User, g)
			if err != nil {
				s.log.Printf("moving the fake %s to %s: %v", bs.Name, c2.User.Embedded[id], err)
			}
			if nb != nil && len(nb.Files) > 0 {
				st.Baits[id] = nb
			}
			s.log.Printf("%s (%s): moved the fake %s to %s", old, ids[id], bs.Name, c2.User.Embedded[id])
		}
		return nil
	})
	if err := s.reload(); err != nil {
		s.log.Printf("reload after moving fake profiles: %v", err)
	}
	return true
}

// tookProfile reports whether path is a file of a fake profile whose folder
// the real browser has made its own: the browser holding it open is just the
// browser using its own profile (see onBlocked).
func (s *server) tookProfile(path string, st *config.State) bool {
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	id, ok := s.eng.IsBait(path)
	if !ok || cfg == nil || st == nil || st.Baits[id] == nil {
		return false
	}
	spec, ok := baits.SpecByID(cfg, id)
	u := st.OwnerOf(st.Baits[id], cfg.User)
	return ok && spec.Inside != nil && (baits.Adopted(spec, u) || baits.TakenOver(spec, u))
}

// A secondary account keeps its profile names in BaitOwners. Plant the
// replacement first. If either step fails, keep the original on record.
func (s *server) moveAccountProfiles(cfg *config.Config, snapshot *config.State) bool {
	var ids []string
	for key, b := range snapshot.Baits {
		if b == nil || b.Status == "retired" || key != config.AccountBaitID(b.Owner, b.ID) || !cfg.Protects(b.Owner) || snapshot.Accounts[b.Owner].Skipped != "" {
			continue
		}
		spec, ok := baits.SpecByID(cfg, key)
		u := snapshot.OwnerOf(b, cfg.User)
		if !ok || spec.Inside == nil || u.Profile == "" {
			continue
		}
		if baits.Adopted(spec, u) || baits.TakenOver(spec, u) || baits.Crowded(spec, u) {
			ids = append(ids, key)
		}
	}
	if len(ids) == 0 {
		return false
	}
	s.guard(nil)
	for _, key := range ids {
		err := config.UpdateState(func(st *config.State) error {
			b := st.Baits[key]
			if b == nil || b.Status == "retired" || b.Owner != snapshot.Baits[key].Owner || !b.CreatedAt.Equal(snapshot.Baits[key].CreatedAt) {
				return errStale
			}
			u := st.OwnerOf(b, cfg.User)
			spec, ok := baits.SpecByID(cfg, key)
			if !ok || spec.Inside == nil || u.Profile == "" || b.Owner != u.SID {
				return errStale
			}
			folder := baits.FreeProfile(spec, u)
			if folder == "" || strings.EqualFold(folder, baits.ProfileFolder(u, b.ID)) {
				return errStale
			}
			if u.Embedded == nil {
				u.Embedded = map[string]string{}
			}
			u.Embedded[b.ID] = folder
			next, err := baits.Create(spec, u, baits.GenFromPersona(st.Accounts[u.SID].Persona))
			if err != nil {
				if next != nil {
					baits.Discard(next, u)
				}
				return err
			}
			if err := baits.Remove(b, u); err != nil {
				baits.Discard(next, u)
				return err
			}
			st.Baits[key] = next
			st.RecordOwner(u)
			return nil
		})
		if err != nil && err != errStale {
			s.log.Printf("moving a secondary account profile: %v", err)
		}
	}
	if err := s.reload(); err != nil {
		s.log.Printf("reloading moved account profiles: %v", err)
	}
	return true
}
