package service

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Inner baits (an experiment: see baits/inner.go), the service's part:
// planted while the switch is on, for every protected person, wherever
// Discord is installed and has made its login folder; removed (exactly the
// files ABA planted, as its state records them) when it's switched off.
// Discord deleting one is housekeeping: it's planted again quietly, each
// time a little later than the last (baits.InnerWait), and each re-plant is
// in the log for the test to count.

// innerMu keeps two checks from planting the same inner bait at once.
var innerMu sync.Mutex

// innerOn is whether the experiment's switch is on.
func innerOn(cfg *config.Config) bool { return cfg != nil && cfg.Experiments.DiscordInnerBait }

// innerID is inner bait spec's state ID for the person u.
func innerID(cfg *config.Config, u config.UserInfo, spec baits.Spec) string {
	if u.SID == cfg.User.SID {
		return spec.ID
	}
	return config.AccountBaitID(u.SID, spec.ID)
}

// syncInner plants the inner baits that should be there and aren't, and
// removes them all when the switch is off. It reports whether it changed
// anything (the watches are then loaded again).
func (s *server) syncInner(cfg *config.Config, sec *config.Secrets) bool {
	if cfg == nil || !baits.PlacesLoaded() {
		return false
	}
	innerMu.Lock()
	defer innerMu.Unlock()
	st, err := config.LoadState()
	if err != nil {
		return false
	}
	if !innerOn(cfg) {
		return s.removeInner(st)
	}
	var planted []string
	g0 := baits.GenFromPersona(st.Persona)
	if sec != nil {
		for _, t := range sec.Beacon.Tokens {
			g0.Beacon[t.Kind] = t.Data
		}
	}
	for _, u := range st.ProtectedUsers(cfg) {
		g := g0
		if u.SID != cfg.User.SID {
			g = baits.GenFromPersona(st.Accounts[u.SID].Persona)
		}
		for _, spec := range baits.InnerSpecs(baits.InnerDiscord) {
			id := innerID(cfg, u, spec)
			if st.Baits[id] != nil {
				continue // (the health check keeps it)
			}
			if _, why := baits.InnerReady(spec, u); why != "" {
				if s.once("inner-skip|"+id+"|"+why, 24*time.Hour) {
					s.log.Printf("inner bait %s: not planted: %s", id, why)
				}
				continue
			}
			bs, err := plantInner(spec, u, g)
			if err != nil {
				s.log.Printf("inner bait %s: not planted: %v", id, err)
				continue
			}
			err = config.UpdateState(func(cur *config.State) error {
				if cur.Baits[id] != nil {
					return errStale
				}
				if cur.Baits == nil {
					cur.Baits = map[string]*config.BaitState{}
				}
				cur.Baits[id] = bs
				return nil
			})
			if err != nil {
				// Not on record: not left behind either.
				baits.Remove(bs, u)
				continue
			}
			planted = append(planted, id)
			s.log.Printf("inner bait %s: planted %s (%s)", id, bs.Files[0].Path, firstWords(bs))
		}
	}
	if len(planted) == 0 {
		return false
	}
	if err := s.reload(); err != nil {
		s.log.Printf("reload after planting inner baits: %v", err)
	}
	return true
}

// plantInner is baits.PlantInner, a variable for tests.
var plantInner = baits.PlantInner

// firstWords says whether an inner bait lists first in its folder now.
func firstWords(bs *config.BaitState) string {
	if baits.InnerFirst(bs) {
		return "lists before every Discord table and log file there"
	}
	return "does NOT list before every Discord table and log file there"
}

// removeInner takes every inner bait away (the switch is off): exactly the
// files its state records, each only if it's still as ABA left it.
func (s *server) removeInner(st *config.State) bool {
	var ids []string
	for id := range st.Baits {
		if baits.IsInner(id) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return false
	}
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	s.guard(nil) // (let go of the files about to be removed; reload re-arms the rest)
	config.UpdateState(func(cur *config.State) error {
		for _, id := range ids {
			bs := cur.Baits[id]
			if bs == nil {
				continue
			}
			u := cur.OwnerOf(bs, cfg.User)
			if err := baits.Remove(bs, u); err != nil {
				s.log.Printf("inner bait %s: removing it: %v", id, err)
				continue
			}
			s.log.Printf("inner bait %s: removed (the experiment is off)", id)
			delete(cur.Baits, id)
		}
		return nil
	})
	if err := s.reload(); err != nil {
		s.log.Printf("reload after removing inner baits: %v", err)
	}
	return true
}

// innerHealth is the health check's look at inner bait id (the state
// snapshot's bs): when its file is gone, it's planted again (or waits),
// and done is true; otherwise the usual checks go on. alert, when not
// nil, is to be raised after the check (something that isn't Discord
// deleted it).
func (s *server) innerHealth(cfg *config.Config, id string, bs *config.BaitState, spec baits.Spec, u config.UserInfo, g *baits.Gen) (done bool, alert func()) {
	if len(bs.Files) > 0 {
		if _, err := os.Lstat(bs.Files[0].Path); !errors.Is(err, os.ErrNotExist) {
			if bs.Status == "waiting" {
				bs.Status, bs.StatusNote = "ok", ""
			}
			return false, nil
		}
	}
	if !innerOn(cfg) {
		return true, nil // (removed by syncInner)
	}
	now := time.Now()
	byApp := s.eng != nil && s.eng.InnerDeleted(id)
	who := "something that isn't Discord"
	if byApp {
		who = "Discord itself"
	}
	if strings.HasPrefix(bs.StatusNote, "experiment: removed by Discord itself") {
		byApp, who = true, "Discord itself" // (noted at an earlier check)
	}
	if _, why := baits.InnerReady(spec, u); why != "" {
		bs.Status, bs.StatusNote = "waiting", "experiment: "+why+"; planted again once it's back"
		if s.once("inner-gone|"+id, time.Hour) {
			s.log.Printf("inner bait %s: its file is gone and it isn't planted again for now: %s", id, why)
		}
		return true, nil
	}
	if wait := baits.InnerWait(bs, now); wait > 0 {
		bs.Status, bs.StatusNote = "waiting", fmt.Sprintf("experiment: removed by %s; planted again in %s", who, wait.Round(time.Second))
		if s.once("inner-wait|"+id+"|"+bs.ReplantedAt.String(), time.Hour) {
			s.log.Printf("inner bait %s: removed by %s; planted again in %s (re-planted %d times in all, %d in a row)", id, who, wait.Round(time.Second), bs.Replants, bs.ReplantStreak)
		}
		return true, nil
	}
	innerMu.Lock()
	defer innerMu.Unlock()
	var planted *config.BaitState
	var perr error
	err := config.UpdateState(func(cur *config.State) error {
		c := cur.Baits[id]
		if c == nil || !c.CreatedAt.Equal(bs.CreatedAt) {
			return errStale
		}
		nb, err := plantInner(spec, u, g)
		if err != nil {
			perr = err
			return errStale
		}
		c.Files, c.Status, c.StatusNote = nb.Files, "ok", "experiment: planted again "+now.Format("Jan 2 15:04")+" (removed by "+who+")"
		baits.NoteInnerReplant(c, now)
		planted = c
		return nil
	})
	switch {
	case perr != nil:
		bs.Status, bs.StatusNote = "error", "experiment: "+perr.Error()
		s.log.Printf("inner bait %s: planting it again: %v", id, perr)
		return true, nil
	case err != nil || planted == nil:
		return true, nil
	}
	*bs = *planted
	s.log.Printf("inner bait %s: planted again as %s, removed by %s (re-planted %d times in all, %d in a row; %s)", id, bs.Files[0].Path, who, bs.Replants, bs.ReplantStreak, firstWords(bs))
	if byApp || s.eng == nil {
		return true, nil
	}
	name, path := bs.Name, bs.Files[0].Path
	return true, func() {
		s.eng.SystemAlert(alerts.KindBaitMissing, config.TierWarn, "A bait disappeared: "+name,
			"ABA put it back. Discord didn't delete it: if you didn't, something else did.",
			[]alerts.BaitHit{{ID: id, Name: name, Path: path, Access: "missing", Time: now}})
	}
}
