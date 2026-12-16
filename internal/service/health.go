package service

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/platform"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/netguard"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/people"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// healthItem is one line of the health check. lasting, when given, is a
// lasting state's key and what it is now (config.HealthItem's Key and
// State): one the person may say "I know" about (config/known.go).
func healthItem(name string, ok bool, detail string, lasting []string) config.HealthItem {
	h := config.HealthItem{Name: name, OK: ok, Detail: detail}
	if len(lasting) > 0 {
		h.Key = lasting[0]
	}
	if len(lasting) > 1 {
		h.State = lasting[1]
	}
	return h
}

// errStale ends a state update that has nothing to write (see healthCheck).
var errStale = errors.New("nothing to save")

// healthEvery is how often the health check runs by itself.
const healthEvery = 5 * time.Minute

// healthCheck keeps the tripwire armed: auditing on, baits present with their
// audit rules, decoys retired when the real app appears, Recent files clean.
//
// everyBait: look at every bait's file again. Without it (a configuration
// reload: an answer to a catch, a setting), a bait that was fine at a check
// less than healthEvery ago isn't looked at again: each look opens the
// bait's file, and on Windows takes instant freeze off it for that moment
// (see recheckBait).
func (s *server) healthCheck(startup, everyBait bool) {
	s.mu.Lock()
	cfg, sec := s.cfg, s.secrets
	s.mu.Unlock()
	if cfg == nil {
		return
	}
	// (ABA's own looks at the baits move their last-read times: atimetrip.go.
	// The programs let go since the last check are credited first.)
	defer s.lookAtBaits()()
	// ABA's data folder open to others (File Explorer's "Continue"): closed again.
	if !startup {
		s.guardData(false)
	}
	// Before the browsers get to a fake profile's name for one you add.
	if s.moveCrowdedProfiles(cfg) {
		s.mu.Lock()
		cfg = s.cfg
		s.mu.Unlock()
	}
	// Baits macOS or Windows didn't let setup plant: now, if it lets the service.
	if s.plantWaiting() {
		s.mu.Lock()
		cfg, sec = s.cfg, s.secrets
		s.mu.Unlock()
	}
	// Browsers installed since setup: their fake profiles (latebrowsers.go).
	if s.plantLateBrowsers() {
		s.mu.Lock()
		cfg, sec = s.cfg, s.secrets
		s.mu.Unlock()
	}
	// The experiment's baits inside Discord's own folder (innerbait.go):
	// planted while it's on, removed when it's off.
	if s.syncInner(cfg, sec) {
		s.mu.Lock()
		cfg, sec = s.cfg, s.secrets
		s.mu.Unlock()
	}
	// Decoys whose real app had them open when they were to be retired: now,
	// unless it still runs (see RetireDecoy).
	s.mu.Lock()
	later := map[string]string{}
	for id, why := range s.retireLater {
		later[id] = why
	}
	s.mu.Unlock()
	for id, why := range later {
		s.RetireDecoy(id, why)
	}
	var health []config.HealthItem
	add := func(name string, ok bool, detail string, lasting ...string) {
		health = append(health, healthItem(name, ok, detail, lasting))
	}

	// 1. What the operating system needs switched on to notice bait reads at
	// all (on Windows, the system audit policy).
	s.detectionHealth(startup, add)
	placesHealth(add)
	s.placesCheck()

	// 2. Baits.
	var retire []string
	var raised []func()
	formerIDs := map[string]string{} // bait files moved away: file ID -> bait path
	g := (*baits.Gen)(nil)
	ok, total := 0, 0
	// Work on a snapshot: checking and repairing ~40 files is slow (each open
	// also passes through instant freeze), and holding the state lock that long
	// once made `aba release` time out. Results are saved briefly at the end.
	st, err := config.LoadState()
	if err != nil {
		// Keep the existing watch set until we can read its replacement.
		s.baitCheckFailed(err)
		return
	}
	if _, known := st.BaitOwners[cfg.User.SID]; people.FillOwners(st, cfg.User) || (!known && cfg.User.SID != "") {
		// Whose each bait is, on record (baits from before it was: see
		// people.FillOwners), so each is put right in its own person's folders.
		config.UpdateState(func(cur *config.State) error {
			people.FillOwners(cur, cfg.User)
			cur.RecordOwner(cfg.User)
			return nil
		})
		st.RecordOwner(cfg.User)
	}
	// Hidden or shown as you chose (see keepHidden); what's put back below
	// comes back that way too (baits.Repair).
	if s.keepHidden(cfg) {
		fresh, err := config.LoadState()
		if err != nil {
			fresh = st
		}
		st = fresh
		people.FillOwners(st, cfg.User) // (the snapshot's, as above)
	}
	{
		g = baits.GenFromPersona(st.Persona)
		if sec != nil {
			for _, t := range sec.Beacon.Tokens {
				g.Beacon[t.Kind] = t.Data
			}
		}
		primaryGen := g
		gens := map[string]*baits.Gen{}
		retiring := baits.RecentlyRetired(st, retireLimit)
		for id, bs := range st.Baits {
			if st.Accounts[bs.Owner].Skipped != "" || !cfg.Protects(bs.Owner) {
				continue
			}
			if bs.Status == "retired" {
				continue
			}
			total++
			spec, known := baits.SpecByID(cfg, id)
			u := st.OwnerOf(bs, cfg.User) // whose folders it's in
			account, owner := "", ""
			if u.SID != "" {
				owner = config.AccountID(u.SID)
			}
			if len(st.Accounts) > 1 {
				account = u.Name
			}
			g = primaryGen
			if u.SID != cfg.User.SID && config.CatalogBaitID(id) != id {
				if gens[u.SID] == nil {
					gens[u.SID] = baits.GenFromPersona(st.Accounts[u.SID].Persona)
				}
				g = gens[u.SID]
			}
			// Inside Discord's own folder (an experiment): when Discord
			// removes it, planted again, quietly and less and less often.
			if known && spec.Within != nil {
				done, alert := s.innerHealth(cfg, id, bs, spec, u, g)
				if alert != nil {
					raised = append(raised, alert)
				}
				if done {
					ok++
					continue
				}
			}
			// A fake profile inside a real browser that the browser has now taken
			// as one of its own (it reached that profile number): out of its way.
			if known && baits.Adopted(spec, u) && s.mayRetire(retiring, id, bs.Name) {
				retiring++
				retire = append(retire, id)
				name := bs.Name
				raised = append(raised, func() {
					s.eng.SystemAlert(alerts.KindDecoyRetired, config.TierWarn, "Retired bait: "+name,
						"The browser now uses that profile folder itself, so ABA removed its fake data from it. If you didn't just create a browser profile, something else registered it, to switch this bait off.", nil)
				})
				continue
			}
			if known && spec.Kind != baits.KindFile {
				if m, genuine := baits.Installed(spec, u); m != "" {
					name := bs.Name
					switch {
					case !genuine:
						// Something that looks like the app's program but isn't: the
						// cheap way to get ABA to remove a decoy by itself. Keep it.
						if s.once("fake|"+strings.ToLower(m), 24*time.Hour) {
							raised = append(raised, func() {
								s.eng.SystemAlert(alerts.KindTamper, config.TierCritical, "Something tried to get a decoy retired: "+name,
									m+" appeared, but it isn't the genuine app (it isn't signed by its publisher). A file like that is what you'd plant to make ABA remove its fake "+name+" data by itself, so ABA kept the decoy. If it's a build of the app you installed yourself, remove the decoy with `aba configure`.", nil)
							})
						}
					case appRunning(spec):
						// The real app is running with the decoy's files as its own
						// (it moved into it): retired once it has closed, not from
						// under it. Not checked or put right meanwhile either: it's
						// the app's to change.
						ok++
						continue
					case !s.mayRetire(retiring, id, name):
						// A second one within a day: refused, and said so.
					default:
						retiring++
						retire = append(retire, id)
						raised = append(raised, func() {
							s.eng.SystemAlert(alerts.KindDecoyRetired, config.TierWarn, "Retired decoy: "+name,
								"The real app is now installed ("+m+"), so ABA removed its fake data to stay out of its way. If you didn't install it, something else did, to switch this bait off.", nil)
						})
						continue
					}
				}
			}
			if startup && known {
				baits.Blend(bs, spec, u, g) // installs from older versions: see baits.Blend
			}
			if !everyBait && !recheckBait(bs, st.Accounts[u.SID].AddedAt, time.Now()) {
				ok++
				continue
			}
			probs := baits.Check(bs)
			bs.LastCheck = time.Now()
			if len(probs) > 0 {
				// Something's wrong: put it right, but only if it's still on record
				// as it was when this check took its snapshot. A bait removed (or
				// planted anew) since isn't this check's to put back: doing that
				// left a decoy on disk that nothing knew about. Decided under the
				// state lock, which `aba bait remove` holds while it deletes.
				var rerr error
				stale := false
				err := config.UpdateState(func(cur *config.State) error {
					c := cur.Baits[id]
					if c == nil || !c.CreatedAt.Equal(bs.CreatedAt) {
						stale = true
						return errStale
					}
					c.LastCheck = bs.LastCheck
					st.Baits[id], bs = c, c
					if probs = baits.Check(c); len(probs) == 0 {
						return errStale // put right meanwhile
					}
					rerr = verifiedRepair(known, func() error {
						return baits.Repair(c, spec, st.OwnerOf(c, cfg.User), g, probs)
					}, func() []baits.Problem { return baits.Check(c) })
					return nil
				})
				switch {
				case stale:
					total--
					continue
				case err != nil && !errors.Is(err, errStale):
					bs.Status, bs.StatusNote = "error", err.Error()
					continue
				case rerr != nil:
					bs.Status, bs.StatusNote = "error", rerr.Error()
					continue
				}
			}
			if len(probs) == 0 {
				bs.Status, bs.StatusNote = "ok", ""
				ok++
				continue
			}
			var hits []alerts.BaitHit
			kind, title := "", ""
			for _, p := range probs {
				switch p.Kind {
				case "missing":
					kind, title = alerts.KindBaitMissing, "A bait disappeared: "+bs.Name
				case "no-audit":
					if kind == "" {
						kind, title = alerts.KindAuditRemoved, "A bait lost its tripwire: "+bs.Name
					}
				}
				hits = append(hits, alerts.BaitHit{ID: id, Name: bs.Name, Account: account, AccountID: owner, Path: p.File, Access: p.Kind, Time: time.Now()})
			}
			bs.Status, bs.StatusNote = "ok", "repaired "+time.Now().Format("Jan 2 15:04")
			ok++
			// Where the files that disappeared went: a file moved away is
			// still the bait to read (see FormerFileIDs).
			var movedTo []string
			followed := false
			for _, p := range probs {
				if p.Kind != "missing" {
					continue
				}
				for _, c := range s.formerCopies(p.File) {
					followed = true
					formerIDs[c.id] = p.File
					if c.exists && !paths.InRecycleBin(c.where) {
						movedTo = append(movedTo, c.where)
					}
				}
			}
			own := kind == alerts.KindBaitMissing && s.eng.OwnDeleted(id)
			if own && followed && len(movedTo) == 0 {
				// You deleted it yourself, in Explorer, for good or to the
				// Recycle Bin: put back without a word (the delete is in the
				// history).
				s.log.Printf("bait %s: put back (its person deleted it in Explorer)", id)
				bs.StatusNote = "put back " + time.Now().Format("Jan 2 15:04") + " after you deleted it"
				continue
			}
			summary := "ABA restored it. If you didn't delete or edit it, something else did."
			if len(movedTo) > 0 && kind == alerts.KindBaitMissing {
				title = "A bait was moved: " + bs.Name
				summary = "ABA put a new one in its place. The moved file is now " + movedTo[0] + ": reading it there is still caught. If you didn't move it, something else did (a program can have Explorer move files for it)."
				hits = append(hits, alerts.BaitHit{ID: id, Name: bs.Name, Account: account, AccountID: owner, Path: movedTo[0], Access: "moved", Time: time.Now()})
			}
			if kind != "" && !startup {
				k, t, h, sm := kind, title, hits, summary
				raised = append(raised, func() {
					s.eng.SystemAlert(k, config.TierWarn, t, sm, h)
				})
			}
		}
		g = primaryGen
		if len(retire) > 0 {
			s.guard(nil) // let go of the files about to be removed; reload re-arms the rest
		}
		for _, id := range retire {
			baits.Retire(st, st.OwnerOf(st.Baits[id], cfg.User), id, "real app installed")
		}
	}
	checked := st
	var orphans, forgot []config.FrozenProcess
	saveErr := config.UpdateState(func(st *config.State) error {
		for fid, p := range formerIDs {
			st.KeepFormerID(fid, p)
		}
		for id, bs := range checked.Baits {
			// Skip baits added, removed or replaced while we were checking.
			if cur := st.Baits[id]; cur != nil && cur.CreatedAt.Equal(bs.CreatedAt) {
				st.Baits[id] = bs
			}
		}
		// Forget frozen processes that no longer exist (or whose number
		// another process has now).
		var live []config.FrozenProcess
		for _, f := range st.Frozen {
			if stillFrozen(f, procinfo.Alive, procinfo.ImagePath) {
				live = append(live, f)
			} else {
				forgot = append(forgot, f)
			}
		}
		// And let go of what's frozen for a catch nobody can see any more
		// (its file is gone from History): nothing in the app would show
		// it, or let it go (orphanFrozen).
		live, orphans = orphanFrozen(live, time.Now(), alerts.Gone)
		st.Frozen = live
		if st.Persona == nil {
			st.Persona = g.Persona()
		}
		return nil
	})
	if saveErr != nil {
		if len(retire) > 0 {
			if err := s.reload(); err != nil {
				s.log.Printf("restoring bait watches: %v", err)
			}
		}
		s.baitCheckFailed(saveErr)
		return
	}
	for _, f := range raised {
		f()
	}
	if len(forgot) > 0 {
		s.log.Printf("forgot %d frozen process(es) that no longer run (or whose number another process has now): %s", len(forgot), frozenNames(forgot))
		s.publishSoon()
	}
	for _, f := range orphans {
		procinfo.Resume(f.PID)
		s.log.Printf("let go of %s (pid %d): frozen for alert %s, which is gone from History, so nothing could show it or let it go", f.Image, f.PID, f.AlertID)
	}
	if len(retire) > 0 {
		s.reload()
	} else {
		s.baitsChanged(checked.WatchState(cfg)) // a repaired bait is a new file
		s.syncRecorder(checked)                 // new browser profiles, a wallet installed…
	}
	s.watchHealth(add)
	s.recorderHealth(add)
	add("Baits", total > 0 && ok == total, fmt.Sprintf("%d of %d healthy", ok, total))
	if names := baits.WaitingNames(checked); len(names) > 0 {
		// Not baits yet (see baits.Wait): said apart from the ones in place.
		list := fmt.Sprintf("%d not planted yet (%s)", len(names), strings.Join(names, ", "))
		ok, why := s.waitingHealth(cfg, checked)
		if state := waitingState(ok); state != "" {
			// a choice of yours (Controlled folder access on), or a folder
			// that isn't there: one you may say "I know" about
			add("Baits waiting", ok, list+": "+why, "baits-waiting", state)
		} else {
			add("Baits waiting", ok, list+": "+why)
		}
	}
	if cfg.InstantFreeze {
		// A guard is down for a moment after each open (and during this check),
		// so "most of them" is healthy; one that stays down is reported by onBlocked.
		armed, want := s.guardCounts()
		detail := fmt.Sprintf("guarding %d of %d bait files", armed, want)
		paused, bad := s.instantPauseWords()
		if paused != "" {
			detail += "; " + paused
		}
		add("Instant freeze", armed > 0 && want > 0 && !bad, detail)
	} else {
		add("Instant freeze", true, "off")
	}

	// 3. Recent files: shortcuts to baits invite apps like Copilot to read them.
	if cfg.CleanRecent {
		st, _ := config.LoadState()
		if st != nil {
			if removed := baits.CleanRecent(cfg.User, baits.Index(st)); len(removed) > 0 {
				s.log.Printf("removed %d Recent-files shortcut(s) to baits", len(removed))
			}
		}
	}

	// 4. Network guard visibility (after dropping the rules of connections
	// a caught program had open that are gone now).
	netguard.Tidy()
	if ns, err := netguard.GetStatus(); err != nil {
		add("Network guard", false, err.Error())
	} else if ns.Isolated {
		add("Network guard", true, platform.Capital(platform.PC)+" is ISOLATED (when it's safe, reconnect it "+hint("Settings > Upkeep, Let go of everything", "aba release")+")")
	} else {
		add("Network guard", true, fmt.Sprintf("ready (%d active rules)", ns.Rules))
	}

	if err := config.UpdateState(func(st *config.State) error {
		// (what the person said they know about stays quiet while it's
		// the same, and speaks again once it changes: config/known.go)
		st.ReviewKnown(health, time.Now())
		st.Health = watcherHealth(health, watcherFailed(st.Health))
		st.Heartbeat = time.Now()
		return nil
	}); err != nil {
		s.log.Printf("saving health check: %v", err)
		return
	}
	// the recorder's sync started above may have finished while this
	// check went on: its line as of now (the sync says it again when it ends)
	s.refreshRecorderHealth()
	s.letGoLonelyConsoles()
	s.reconcileHolds()
	s.publish()
}

// recheckBait: a health check that isn't asked to look at every bait (a
// configuration reload) still looks at bs when it's new, its last check
// predates enrollment, failed or is at least healthEvery old. Each look opens
// the bait's files (its size, its tripwire): on Windows that takes instant
// freeze off each file for a few ms (the guard lets ABA's own open go at
// once, and an open by another program in that moment goes through unpaused:
// the event log still reports and judges it). Answering a catch (`aba trust`,
// `aba resume --ignore`, "Not mine") reloads the configuration, and so did a
// look at all ~40 baits each time.
func recheckBait(bs *config.BaitState, enrolled, now time.Time) bool {
	return bs.LastCheck.IsZero() || bs.LastCheck.Before(enrolled) || bs.Status != "ok" ||
		now.Sub(bs.LastCheck) >= healthEvery || now.Before(bs.LastCheck)
}

// A repair can skip files no longer in the current specification.
func verifiedRepair(known bool, repair func() error, check func() []baits.Problem) error {
	if !known {
		return errors.New("couldn't repair this bait because its definition is unavailable")
	}
	if err := repair(); err != nil {
		return err
	}
	if left := check(); len(left) > 0 {
		return fmt.Errorf("bait still needs repair (%s)", left[0].Kind)
	}
	return nil
}

func (s *server) baitCheckFailed(cause error) {
	s.log.Printf("checking bait records: %v", cause)
	if err := config.UpdateState(func(st *config.State) error {
		h := config.HealthItem{Name: "Baits", Detail: "ABA couldn't verify the bait records. It will retry at the next check."}
		for i := range st.Health {
			if st.Health[i].Name == h.Name {
				st.Health[i] = h
				return nil
			}
		}
		st.Health = append(st.Health, h)
		return nil
	}); err != nil {
		s.log.Printf("saving bait check failure: %v", err)
		return
	}
	s.publishSoon()
}
