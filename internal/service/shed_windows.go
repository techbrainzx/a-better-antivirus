package service

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/instant"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// The instant guards pausing on a slow PC (instant's wave.go, security
// review 2026-12-14 U01): never silent. While they let opens go at once,
// Home's Instant freeze line says so; a read in that window by a program
// nothing vouches for is a catch of its own (engine.NoteGuardsDegraded);
// and a program that was among the busiest at two pauses is named, and
// marked, so its own bait read is judged as strictly.

const shedWhy = "the PC was too slow for ABA to answer in time, so bait opens were let go at once and judged from the event log a moment later"

const capWhy = "ABA got too little processor time to judge a bait's opener within its hold limit, so the open was let go and its read is judged from the event log a moment later"

// onCapped: the hold cap let an opener go before its guard had judged it
// (U01 round 2): said on Home's Instant freeze line for a while, logged with
// what was let go, and the read, which the event log reports, judged
// strictly when it comes (engine.NoteGuardsDegraded: nothing vouching for
// the opener makes it a catch, frozen after the read).
func (s *server) onCapped(path string, at time.Time, held time.Duration, pids []uint32) {
	var who []string
	for _, p := range pids {
		who = append(who, busyName(instant.Busy{PID: p}))
	}
	s.log.Printf("instant: %s: opener let go at the hold limit after %d ms, before ABA had judged it (who woke then: %s): the read is judged strictly from the event log", path, held.Milliseconds(), orNone(strings.Join(who, ", ")))
	now := time.Now()
	from := at
	if from.IsZero() || now.Sub(from) > held+time.Minute {
		from = now.Add(-held)
	}
	s.eng.NoteGuardsDegraded(from.Add(-time.Second), now.Add(30*time.Second), "ABA's instant freeze let an open go at its hold limit")
	s.degr.begin(from, capWhy, strings.Join(who, ", "))
	s.checkSoon(0)
	// (Over once no other open was let go for a minute.)
	s.capEnd.Store(now.UnixNano())
	time.AfterFunc(time.Minute+time.Second, func() {
		if time.Since(time.Unix(0, s.capEnd.Load())) >= time.Minute {
			if on, _ := s.wave.Shedding(); !on {
				s.degr.end(time.Now())
				s.checkSoon(0)
			}
		}
	})
}

func orNone(s string) string {
	if s == "" {
		return "not known"
	}
	return s
}

func (s *server) initShedWatch() {
	s.wave.OnShed = func(ev instant.ShedEvent) {
		who := busyNames(ev.Look.Busy)
		s.degr.begin(ev.At, shedWhy, who)
		s.eng.NoteGuardsDegraded(ev.At, ev.At.Add(ev.For), "ABA's instant freeze was paused on a slow PC")
		for _, b := range ev.Repeat {
			name := busyName(b)
			s.log.Printf("instant: %s was among the busiest programs at two pauses of instant freeze: named, and its bait reads are judged strictly", name)
			s.eng.NoteFlood(b.PID, "it kept the PC so busy that ABA's instant freeze paused, more than once while it ran")
		}
		s.checkSoon(0)
		// (The wave notices the end at the next open; with none, here.)
		time.AfterFunc(ev.For+time.Second, func() {
			if on, _ := s.wave.Shedding(); !on {
				s.wave.Mode()
			}
		})
	}
	s.wave.OnShedEnd = func(n int, lasted time.Duration) {
		s.degr.end(time.Now())
		s.checkSoon(0)
	}
}

// instantPauseWords is what the health check's Instant freeze line says
// about pauses (now: not OK).
func (s *server) instantPauseWords() (string, bool) {
	return s.degr.words(time.Now(), "paused")
}

func busyName(b instant.Busy) string {
	img, err := procinfo.ImagePath(b.PID)
	if err != nil || img == "" {
		return fmt.Sprintf("pid %d", b.PID)
	}
	return fmt.Sprintf("%s (pid %d)", filepath.Base(img), b.PID)
}

func busyNames(bs []instant.Busy) string {
	var out []string
	for _, b := range bs {
		out = append(out, busyName(b))
		if len(out) == 2 {
			break
		}
	}
	return strings.Join(out, ", ")
}
