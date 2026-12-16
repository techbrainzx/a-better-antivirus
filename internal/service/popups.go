package service

// The popups the service started (`aba notify` on a desktop without the
// app): each one waits until the person answers it. Nothing closed them
// before, so a PC nobody sat at collected one per catch,
// each a process (and on Windows a console host and a window on the
// desktop); the test's end-to-end run left dozens stacked on the screen.
//
// Now they're kept here and closed when they aren't wanted any more:
//   - the alert was answered somewhere else (the app, the CLI, a
//     later popup): its question is gone;
//   - a newer popup of the same alert and kind came (it says the same, newer);
//   - more than maxPopups wait on one screen: the oldest goes. Its alert
//     stays in the history and the toast centre, its program as frozen as
//     it was: only the window goes;
//   - the service stops (closeAll): a popup no service keeps would stay.
//
// The notifications that wait for a click (`aba notify` for a toast: on
// macOS and Linux it waits up to a day for its Details button) are kept
// the same way, as kind popupToast, with a cap of their own (maxToasts).
// Closing one ends the process (and on macOS ABA.app's notifier under it);
// the notification itself stays in the notification centre.

import (
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/session"
)

// maxPopups is how many popups may wait on one person's screen at once;
// maxToasts how many waiting notifications.
const (
	maxPopups = 3
	maxToasts = 4
)

// popupMaxAge: a popup still up after this long is closed, answered or
// not (its alert stays in the history and the app). The notifications that
// wait for a click give up after a day as well.
const popupMaxAge = 24 * time.Hour

// popupTidyEvery is how often the popups still up are checked against
// their alerts (only while there are any).
const popupTidyEvery = 5 * time.Second

// popupProc is a popup the service started (session.Popup).
type popupProc interface {
	Session() uint32
	Running() bool
	End()
}

// Popup kinds: questions and notifications.
const (
	popupAlert = "alert"
	popupToast = "toast"
)

// capOf is the cap kind's popups share on a screen.
func capOf(kind string) int {
	if kind == popupToast {
		return maxToasts
	}
	return maxPopups
}

// sameCap: a and b count towards the same cap.
func sameCap(a, b string) bool { return (a == popupToast) == (b == popupToast) }

type shownPopup struct {
	alert, kind string
	// asked: its alert was waiting for an answer when it was shown. Only
	// those close when the alert is answered elsewhere; one that only tells
	// (the program was killed already, a test) stays until it's read or
	// pushed out by newer ones.
	asked bool
	p     popupProc
	at    time.Time // when it was shown
}

type popupSet struct {
	mu      sync.Mutex
	list    []shownPopup // oldest first
	ticking bool
	// answered reports whether alert id no longer waits for an answer
	// (nil: alertAnswered; swapped in tests).
	answered func(id string) bool
	// every is how often tick tidies (0: popupTidyEvery; < 0: never, for
	// tests).
	every time.Duration
	now   func() time.Time // nil: time.Now (tests)
}

func (s *popupSet) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// alertAnswered: the alert was answered (resolved), or is gone.
func alertAnswered(id string) bool {
	a, err := alerts.Load(id)
	return err != nil || a.Status == "resolved"
}

// add keeps p, the popup of alert (of kind), and closes what it replaces:
// an older popup of the same alert and kind, and past maxPopups on its
// screen, the oldest there. It returns how many it closed.
func (s *popupSet) add(alert, kind string, asked bool, p popupProc) int {
	if p == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropGone()
	closed := 0
	keep := s.list[:0]
	for _, x := range s.list {
		if x.alert == alert && x.kind == kind {
			x.p.End()
			closed++
			continue
		}
		keep = append(keep, x)
	}
	s.list = append(keep, shownPopup{alert: alert, kind: kind, asked: asked, p: p, at: s.clock()})
	// Oldest first: past the cap, the oldest on the same screen go.
	n := 0
	for _, x := range s.list {
		if x.p.Session() == p.Session() && sameCap(x.kind, kind) {
			n++
		}
	}
	keep = s.list[:0]
	for _, x := range s.list {
		if n > capOf(kind) && x.p.Session() == p.Session() && sameCap(x.kind, kind) && x.p != p {
			x.p.End()
			closed++
			n--
			continue
		}
		keep = append(keep, x)
	}
	s.list = keep
	if !s.ticking && s.every >= 0 {
		s.ticking = true
		go s.tick()
	}
	return closed
}

// dropGone forgets the popups that went away (answered, closed). Call with
// mu held.
func (s *popupSet) dropGone() {
	keep := s.list[:0]
	for _, x := range s.list {
		if x.p.Running() {
			keep = append(keep, x)
		} else {
			x.p.End() // lets go of what's left of it
		}
	}
	s.list = keep
}

// tidy closes the popups whose question was answered elsewhere, and any up
// for longer than popupMaxAge, and forgets the ones that went away. It returns how many it closed.
func (s *popupSet) tidy() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropGone()
	answered := s.answered
	if answered == nil {
		answered = alertAnswered
	}
	closed := 0
	keep := s.list[:0]
	for _, x := range s.list {
		if (x.asked && answered(x.alert)) || s.clock().Sub(x.at) > popupMaxAge {
			x.p.End()
			closed++
			continue
		}
		keep = append(keep, x)
	}
	s.list = keep
	return closed
}

// closeAll closes every popup (the service is stopping). It returns how
// many it closed.
func (s *popupSet) closeAll() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropGone()
	for _, x := range s.list {
		x.p.End()
	}
	n := len(s.list)
	s.list = nil
	return n
}

// open is how many popups are up.
func (s *popupSet) open() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropGone()
	return len(s.list)
}

// tick tidies every s.every while any popup is up.
func (s *popupSet) tick() {
	every := s.every
	if every == 0 {
		every = popupTidyEvery
	}
	for {
		time.Sleep(every)
		s.tidy()
		s.mu.Lock()
		if len(s.list) == 0 {
			s.ticking = false
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()
	}
}

// popup starts the popup for alert a (of kind) with input in every session
// with someone at a desktop, and keeps it (see above). It returns how many
// it started.
func (s *server) popup(a *alerts.Alert, kind string, input []byte) (int, error) {
	ps, err := s.alertPopups(a, nil, input)
	s.keepPopups(a, kind, ps)
	return len(ps), err
}

// popupIn is popup for one session.
func (s *server) popupIn(sess uint32, a *alerts.Alert, kind string, input []byte) error {
	ps, err := s.alertPopups(a, &sess, input)
	if len(ps) > 0 {
		s.keepPopups(a, kind, ps)
	}
	return err
}

func (s *server) keepPopups(a *alerts.Alert, kind string, ps []*session.Popup) {
	asked := a.Status != "resolved" && !a.Test
	if asked && len(ps) > 0 {
		s.notes.add(a.ID) // taken down once it's answered (withdraw.go)
	}
	for _, p := range ps {
		if n := s.popups.add(a.ID, kind, asked, p); n > 0 {
			s.log.Printf("desktop notify: alert %s's %s closed %d older one(s) (at most %d wait on a screen)", a.ID, kind, n, capOf(kind))
		}
	}
}

// toastFor shows the notification in input (an envelope for `aba notify`)
// about alert a, kept like a popup: it waits for a click.
func (s *server) toastFor(a *alerts.Alert, input []byte) error {
	ps, err := s.alertPopups(a, nil, input)
	if a != nil {
		s.keepPopups(a, popupToast, ps)
	}
	return err
}

// closePopups closes every popup and waiting notification (the service is
// stopping: nothing would close them after).
func (s *server) closePopups() {
	if n := s.popups.closeAll(); n > 0 {
		s.log.Printf("desktop notify: closed %d popup(s) and waiting notification(s): the service is stopping", n)
	}
}
