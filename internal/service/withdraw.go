package service

// A notification that asked for an answer is taken down once its alert is
// answered, by any route: the app, a popup, a notification's button, `aba
// kill`/`aba resume`, the desktop. They all end in the alert's file
// ("resolved"), not all of them through the service, so the service looks
// there: every noteCheckEvery, only while such a notification is up, for
// each alert it showed one about while the alert was waiting (notify:
// AskingTag gave it a tag then). An answered one gets `aba notify` with a
// withdrawal in each session with someone at the screen (notify:
// withdraw.go), and its popups close at the same moment (popups.tidy)
// rather than at the popups' own next look.
//
// A newer alert still waiting keeps its notification; one that only told
// (no tag) is never taken down; nor is anything about ABA itself.

import (
	"encoding/json"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/notify"
	"github.com/vulnix0x4/a-better-antivirus/internal/session"
)

// noteCheckEvery is how often the alerts with a notification up are
// looked at (only while there are any).
const noteCheckEvery = time.Second

// noteMaxAge: an alert nobody answered within this long is no longer
// looked at (its notification stays where it is).
const noteMaxAge = 24 * time.Hour

// noteSet is the alerts whose notification waits for an answer.
type noteSet struct {
	mu      sync.Mutex
	shown   map[string]time.Time // alert ID -> when its notification was (last) shown
	ticking bool
	// answered: as popupSet's (nil: alertAnswered).
	answered func(id string) bool
	// withdraw takes alert id's notifications down (set by the server).
	withdraw func(id string)
	every    time.Duration // 0: noteCheckEvery; < 0: never ticks (tests)
	now      func() time.Time
}

func (n *noteSet) clock() time.Time {
	if n.now != nil {
		return n.now()
	}
	return time.Now()
}

// add notes that alert id's notification, shown now, waits for an answer.
func (n *noteSet) add(id string) {
	if !notify.ValidWithdraw(id) {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.shown == nil {
		n.shown = map[string]time.Time{}
	}
	n.shown[id] = n.clock()
	if !n.ticking && n.every >= 0 {
		n.ticking = true
		go n.tick()
	}
}

// check takes down the notifications of the alerts answered since, and
// forgets them and the ones too old to wait for. It returns the alerts
// whose notifications it took down.
func (n *noteSet) check() []string {
	answered := n.answered
	if answered == nil {
		answered = alertAnswered
	}
	n.mu.Lock()
	var done []string
	for id, at := range n.shown {
		switch {
		case answered(id):
			done = append(done, id)
			delete(n.shown, id)
		case n.clock().Sub(at) > noteMaxAge:
			delete(n.shown, id)
		}
	}
	withdraw := n.withdraw
	n.mu.Unlock()
	if withdraw != nil {
		for _, id := range done {
			withdraw(id)
		}
	}
	return done
}

// waiting is how many alerts' notifications are looked after.
func (n *noteSet) waiting() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.shown)
}

func (n *noteSet) tick() {
	every := n.every
	if every == 0 {
		every = noteCheckEvery
	}
	for {
		time.Sleep(every)
		n.check()
		n.mu.Lock()
		if len(n.shown) == 0 {
			n.ticking = false
			n.mu.Unlock()
			return
		}
		n.mu.Unlock()
	}
}

// withdrawNote takes alert id's notifications down on every screen, and
// closes its popups now.
func (s *server) withdrawNote(id string) {
	closed := s.popups.tidy()
	b, err := json.Marshal(notify.Envelope{Withdraw: id})
	if err != nil {
		return
	}
	n, err := session.LaunchWithInput(s.cliExe, b, "notify")
	if err != nil {
		s.log.Printf("desktop notify: alert %s was answered; taking its notification down: %v", id, err)
		return
	}
	s.log.Printf("desktop notify: alert %s was answered: its notification taken down (%d screen(s), %d popup(s) closed)", id, n, closed)
}
