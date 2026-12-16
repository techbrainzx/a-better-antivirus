//go:build !windows

package service

import (
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/engine"
)

// The watch partly blind (security review 2026-12-14, U02): the event
// source dropped events (macOS: eslogger fell behind in a flood of file
// opens; Linux: the kernel's queue overflowed, or every hold was taken by
// other programs' opens). Never just a log line:
//
//   - Home says it while it lasts (Watching baits: not OK), and for a day
//     after how often it happened (degraded.go);
//   - the programs behind the flood are named at once, together, grouped
//     by what started them, and dealt with as programs going for ABA's eyes
//     (engine.FloodBlinders: frozen when nothing vouches for them, told
//     about otherwise), and their own bait reads are judged strictly;
//   - a read in the window by a program nothing vouches for is critical
//     (engine.NoteGuardsDegraded);
//   - the baits' last-read times are looked at during and after it
//     (atimetrip.go) every second while it lasts: a bait read whose event
//     was dropped is still noticed, late, not never;
//   - when it's over, the spell itself is an alert: from when to when the
//     watch was partly blind, and who flooded it.

const (
	blindCheck = time.Second     // how often the baits are looked at meanwhile
	blindQuiet = 2 * time.Minute // without another drop: over
)

type dropState struct {
	mu        sync.Mutex
	from      time.Time // the first drop's time
	last      time.Time // the last drop
	marked    time.Time // the engine's window was last extended
	ticking   bool
	reported  map[string]bool
	floodName string
	floodAt   time.Time // the flood's programs were last named
	hits      int       // unseen reads found in this spell
	seenReads []string  // baits read in this spell by a program the watch saw (see atimeTrip.duePending)
	tripOnce  sync.Once
}

// armTrip gives the tripwire its baits (and, the first time, where it
// reports what it finds outside a blind spell).
func (s *server) armTrip(files []string) {
	s.drops.tripOnce.Do(func() {
		s.trip.mu.Lock()
		s.trip.processedTo = s.watchProcessedTo()
		s.trip.touched = func(f string, written time.Time) {
			// (Called with the tripwire's lock let go: see atimeTrip.toTell.)
			err := config.UpdateState(func(st *config.State) error {
				for _, bs := range st.Baits {
					for i := range bs.Files {
						if bs.Files[i].Path == f {
							bs.Files[i].ModTime = written
						}
					}
				}
				return nil
			})
			if err != nil {
				// The record keeps the old write time: the health check would
				// take the bait for changed and put it right.
				s.log.Printf("bait %s was written again to keep it a tripwire, but ABA's record of it couldn't follow: %v", f, err)
			}
		}
		s.trip.later = func(d time.Duration) {
			time.AfterFunc(d, func() {
				s.drops.mu.Lock()
				name := s.drops.floodName
				s.drops.mu.Unlock()
				for _, h := range s.trip.check() {
					s.unseenRead(h, name)
				}
			})
		}
		s.trip.report = func(hits []atimeHit) {
			s.drops.mu.Lock()
			name := s.drops.floodName
			s.drops.mu.Unlock()
			for _, h := range hits {
				s.unseenRead(h, name)
			}
		}
		s.trip.mu.Unlock()
		// (ABA's own changes to a bait, file by file: atimeTrip.ownChange.)
		baits.OwnChange = s.trip.ownChange
	})
	s.trip.arm(files)
}

// blindPulse: events were dropped at about at; producers (nil: not known)
// is how many file events each process made then.
func (s *server) blindPulse(at time.Time, why string, producers []engine.FloodProducer) {
	now := time.Now()
	b := &s.drops
	b.mu.Lock()
	nameNow := len(producers) > 0 && now.Sub(b.floodAt) > 10*time.Second
	if nameNow {
		b.floodAt = now
	}
	b.mu.Unlock()
	who := ""
	if nameNow {
		groups := s.eng.FloodBlinders(producers, why, at)
		who = strings.Join(engine.FloodNames(groups), ", ")
		if who != "" {
			s.log.Printf("watch: %s made most of the file events while some were dropped: named, and dealt with as going for ABA's eyes", who)
		}
	}
	fresh := s.degr.begin(at, why, who)
	b.mu.Lock()
	if b.from.IsZero() || at.Before(b.from) {
		b.from = at
	}
	b.last = now
	mark := now.Sub(b.marked) > 10*time.Second
	if mark {
		b.marked = now
	}
	if who != "" {
		b.floodName = who
	}
	start := !b.ticking
	b.ticking = true
	b.mu.Unlock()
	if mark {
		s.eng.NoteGuardsDegraded(at, now.Add(blindQuiet), "events about files were being dropped")
	}
	if fresh {
		s.log.Printf("watch: file events were dropped (%s): Home says the watch is partly blind; the baits' last-read times are checked meanwhile and after", why)
		s.checkSoon(0)
	}
	if start {
		s.trip.setStrict(true)
		// (Every bait that no longer records a read made sensitive again
		// at once, after what's on them now is judged: round 4.)
		for _, h := range s.trip.rearmSpent() {
			s.unseenRead(h, who)
		}
		for _, h := range s.trip.check() {
			s.unseenRead(h, who)
		}
		time.AfterFunc(blindCheck, s.blindTick)
	}
}

// blindTick looks at the baits' last-read times, and ends the blind spell
// once no events were dropped for blindQuiet.
func (s *server) blindTick() {
	b := &s.drops
	b.mu.Lock()
	last, name := b.last, b.floodName
	b.mu.Unlock()
	for _, h := range s.trip.check() {
		s.unseenRead(h, name)
	}
	if time.Since(last) < blindQuiet {
		time.AfterFunc(blindCheck, s.blindTick)
		return
	}
	for _, h := range s.trip.check() { // (the reads still waiting for the watch: judged strictly)
		s.unseenRead(h, name)
	}
	s.trip.setStrict(false)
	b.mu.Lock()
	from, hits, seenReads := b.from, b.hits, b.seenReads
	b.from, b.ticking, b.floodName, b.reported, b.hits, b.floodAt, b.seenReads = time.Time{}, false, "", nil, 0, time.Time{}, nil
	b.mu.Unlock()
	if d, ok := s.degr.end(last); ok {
		s.log.Printf("watch: no file events dropped for %d s: the watch is whole again (partly blind for %s)", int(blindQuiet/time.Second), d.Round(time.Second))
		s.blindSpellAlert(from, last, name, hits, seenReads)
	}
	s.checkSoon(0)
}

// unseenRead raises the alert for a bait read the watch didn't see.
func (s *server) unseenRead(h atimeHit, flooder string) {
	b := &s.drops
	b.mu.Lock()
	inSpell := b.ticking
	if h.Seen {
		// (Opened by a program the watch saw, while it was partly blind:
		// said in the spell's alert, as possibly read unseen before.)
		if inSpell {
			if !hasString(b.seenReads, h.Path) {
				b.seenReads = append(b.seenReads, h.Path)
			}
			b.mu.Unlock()
			return
		}
		b.mu.Unlock()
		// (Found in a spell, due after it ended: its alert has gone out
		// already, so it's said on its own: round 4, N2.)
		id, _ := s.eng.IsBait(h.Path)
		s.eng.SystemAlert(alerts.KindRead, config.TierWarn, "A bait was opened while ABA's watch was partly blind",
			"A program ABA saw opened this bait while the system was dropping file events, so another program may have read it unseen just before. Check which programs were running then.",
			[]alerts.BaitHit{{ID: id, Name: filepath.Base(h.Path), Path: h.Path, Access: "read", Time: h.By}})
		return
	}
	// One alert per bait per spell; outside a spell each hit is new (the
	// tripwire reports each change of a bait once).
	dup := false
	if inSpell {
		if b.reported == nil {
			b.reported = map[string]bool{}
		}
		dup = b.reported[h.Path]
		b.reported[h.Path] = true
	}
	if !dup {
		b.hits++
	}
	from := b.from
	b.mu.Unlock()
	if dup {
		return
	}
	if inSpell && !s.trip.wroteLately(h.Path, ownWriteQuiet) {
		// (A flood's program let off as typed is frozen now: this read is
		// what the flood hid. Round 4, N3. Not for a bait ABA itself wrote
		// lately: an indexer or sync tool reading it then is expected.
		// Round 5.)
		s.eng.FloodReadFound(h.Path, from)
	}
	id, _ := s.eng.IsBait(h.Path)
	if inSpell {
		s.log.Printf("watch: bait %s was read between %s and %s, while file events were being dropped; the reader wasn't seen (busiest program then: %s)", h.Path, h.After.Format("15:04:05"), h.By.Format("15:04:05"), orNotKnown(flooder))
	} else {
		// (Not in a blind spell: no flood to name. Final test phase, Mac:
		// the old line said "while file events were being dropped" here too.)
		s.log.Printf("watch: bait %s was read (or its times changed: %v) between %s and %s; the watch saw no program open it", h.Path, h.Changed, h.After.Format("15:04:05"), h.By.Format("15:04:05"))
	}
	tier := config.TierWarn
	title := "A bait was read while ABA's watch was overloaded"
	summary := "A bait was read while the system was dropping file events, so ABA couldn't see which program read it. "
	switch {
	case h.Changed:
		title = "A bait's file times were changed without ABA seeing who did it"
		summary = "A bait's times were put back, or the file was given a second name, and ABA's watch saw no program do it: that hides a read. "
	case !inSpell:
		title = "A bait was read without ABA's watch seeing who read it"
		summary = "A bait's last-read time moved, and ABA's watch saw no program open it. "
	}
	if flooder != "" && inSpell {
		tier = config.TierCritical
		summary += "At that moment " + flooder + " was making most of the file events, which is how a stealer hides a read. "
	}
	summary += "Check which programs were running then; if you didn't open this file yourself, treat the secrets on this computer as exposed."
	s.eng.SystemAlert(alerts.KindRead, tier, title, summary,
		[]alerts.BaitHit{{ID: id, Name: filepath.Base(h.Path), Path: h.Path, Access: "read", Time: h.By}})
}

// blindSpellAlert: the watch was partly blind from from to to: an incident
// of its own, whoever caused it (the programs behind the flood were dealt
// with when it began; a bait read found meanwhile has its own alert).
func (s *server) blindSpellAlert(from, to time.Time, who string, hits int, seenReads []string) {
	if from.IsZero() {
		from = to
	}
	summary := fmt.Sprintf("Between %s and %s ABA could not see every file open: the system dropped file events. A read of a bait in that time may have gone unseen. ",
		from.Local().Format("15:04:05"), to.Local().Format("15:04:05"))
	if who != "" {
		summary += "What caused it: " + who + ". "
	} else {
		summary += "No single program was behind most of the events. "
	}
	if hits > 0 {
		summary += fmt.Sprintf("%d bait read(s) ABA didn't see were found: see those alerts. ", hits)
	}
	if len(seenReads) > 0 {
		var names []string
		for _, p := range seenReads {
			names = append(names, filepath.Base(p))
		}
		summary += "Opened in that time by a program ABA saw, but another program may have read them unseen first: " + strings.Join(names, ", ") + ". "
	}
	if hits == 0 && len(seenReads) == 0 {
		summary += "No bait shows a read ABA didn't see"
		if runtime.GOOS == "darwin" {
			// (A clone: cp -c, ditto, Finder's Duplicate, an app's ordinary
			// file copy. Only the native watcher closes it: see the notes.)
			summary += ", but on a Mac a copy the system makes without reading the file leaves no trace"
		}
		summary += ". A big build, index or backup can cause this; if none was running, check what was."
	}
	title := alerts.BlindTitle
	if who != "" || hits > 0 || len(seenReads) > 0 {
		title = alerts.BlindLookTitle
	}
	s.eng.SystemAlert(alerts.KindRead, config.TierWarn, title, summary, nil)
}

func hasString(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

func orNotKnown(s string) string {
	if strings.TrimSpace(s) == "" {
		return "not known"
	}
	return s
}

// blindWords: the health check's part about dropped events, for Watching
// baits (bad: it's going on now).
func (s *server) blindWords() (string, bool) {
	w, bad := s.degr.words(time.Now(), "partly blind (file events dropped)")
	if n := len(s.trip.unrecorded()); n > 0 {
		if w != "" {
			w += "; "
		}
		w += fmt.Sprintf("the backup check of last-read times can't work for %d bait(s): their disk is set not to record reads (noatime)", n)
	}
	return w, bad
}
