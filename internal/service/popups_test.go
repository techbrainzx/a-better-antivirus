package service

import (
	"fmt"
	"testing"
	"time"
)

type fakePopup struct {
	sess          uint32
	running, done bool // done: End was called
}

func (p *fakePopup) Session() uint32 { return p.sess }
func (p *fakePopup) Running() bool   { return p.running && !p.done }
func (p *fakePopup) End()            { p.done = true }

// The test's end-to-end run left dozens of popups stacked on one screen
// (one per catch, none ever closed). At most maxPopups wait
// on a screen: a new one closes the oldest there, never one on another
// person's screen.
func TestPopupsCapped(t *testing.T) {
	s := &popupSet{every: -1}
	var ps []*fakePopup
	for i := 0; i < 30; i++ {
		p := &fakePopup{sess: 1, running: true}
		ps = append(ps, p)
		s.add(fmt.Sprintf("a%d", i), popupAlert, true, p)
	}
	other := &fakePopup{sess: 2, running: true}
	s.add("b", popupAlert, true, other)
	if n := s.open(); n != maxPopups+1 {
		t.Fatalf("%d popups up, want %d", n, maxPopups+1)
	}
	for i, p := range ps {
		if want := i < len(ps)-maxPopups; p.done != want {
			t.Fatalf("popup %d closed=%v, want %v", i, p.done, want)
		}
	}
	if other.done {
		t.Fatal("another person's popup was closed")
	}
}

// A newer popup of the same alert and kind replaces the older one; the
// notification doesn't replace the alert's question.
func TestPopupReplacedBySameAlert(t *testing.T) {
	s := &popupSet{every: -1}
	first := &fakePopup{sess: 1, running: true}
	s.add("a", popupAlert, true, first)
	rep := &fakePopup{sess: 1, running: true}
	s.add("a", popupToast, false, rep)
	if first.done {
		t.Fatal("a notification closed the alert's question")
	}
	again := &fakePopup{sess: 1, running: true}
	s.add("a", popupAlert, true, again)
	if !first.done || again.done || rep.done {
		t.Fatalf("first closed=%v again=%v notification=%v", first.done, again.done, rep.done)
	}
}

// A question answered somewhere else (the app, the CLI) closes
// its popup; one that only tells stays; ones the person closed are
// forgotten and don't count towards the cap.
func TestPopupsTidy(t *testing.T) {
	answered := map[string]bool{}
	s := &popupSet{every: -1, answered: func(id string) bool { return answered[id] }}
	asked := &fakePopup{sess: 1, running: true}
	told := &fakePopup{sess: 1, running: true}
	gone := &fakePopup{sess: 1, running: true}
	s.add("asked", popupAlert, true, asked)
	s.add("told", popupAlert, false, told)
	s.add("gone", popupAlert, true, gone)
	if n := s.tidy(); n != 0 {
		t.Fatalf("closed %d with nothing answered", n)
	}
	answered["asked"], answered["told"] = true, true
	gone.running = false // the person answered it
	if n := s.tidy(); n != 1 || !asked.done || told.done {
		t.Fatalf("closed %d: asked=%v told=%v", n, asked.done, told.done)
	}
	if n := s.open(); n != 1 {
		t.Fatalf("%d up, want 1 (told)", n)
	}
	// Room again: three more fit beside it before it goes.
	for i := 0; i < maxPopups-1; i++ {
		s.add(fmt.Sprintf("n%d", i), popupAlert, true, &fakePopup{sess: 1, running: true})
	}
	if told.done {
		t.Fatal("closed while there was room")
	}
}

// A popup that never started (no one at a desktop) is no popup.
func TestPopupNil(t *testing.T) {
	s := &popupSet{every: -1}
	if n := s.add("a", popupAlert, true, nil); n != 0 || s.open() != 0 {
		t.Fatal("a nil popup was kept")
	}
}

// Waiting notifications have a cap of their own: a burst of them doesn't
// close the questions, nor the questions them. All go when the service
// stops.
func TestToastsCappedApartAndAllClosedAtStop(t *testing.T) {
	s := &popupSet{every: -1}
	var asks, toasts []*fakePopup
	for i := 0; i < 10; i++ {
		a := &fakePopup{sess: 1, running: true}
		n := &fakePopup{sess: 1, running: true}
		asks, toasts = append(asks, a), append(toasts, n)
		s.add(fmt.Sprintf("a%d", i), popupAlert, true, a)
		s.add(fmt.Sprintf("a%d", i), popupToast, true, n)
	}
	if n := s.open(); n != maxPopups+maxToasts {
		t.Fatalf("%d up, want %d", n, maxPopups+maxToasts)
	}
	for i := range asks {
		if want := i < len(asks)-maxPopups; asks[i].done != want {
			t.Fatalf("question %d closed=%v, want %v", i, asks[i].done, want)
		}
		if want := i < len(toasts)-maxToasts; toasts[i].done != want {
			t.Fatalf("notification %d closed=%v, want %v", i, toasts[i].done, want)
		}
	}
	if n := s.closeAll(); n != maxPopups+maxToasts || s.open() != 0 {
		t.Fatalf("closeAll closed %d, %d left", n, s.open())
	}
	for i, p := range append(asks, toasts...) {
		if !p.done {
			t.Fatalf("popup %d still up after closeAll", i)
		}
	}
}

// A popup nobody answers goes after popupMaxAge, its question or not.
func TestPopupsTimeOut(t *testing.T) {
	now := time.Now()
	s := &popupSet{every: -1, answered: func(string) bool { return false }, now: func() time.Time { return now }}
	p := &fakePopup{sess: 1, running: true}
	s.add("a", popupAlert, true, p)
	now = now.Add(popupMaxAge - time.Minute)
	if s.tidy(); p.done {
		t.Fatal("closed before its time")
	}
	now = now.Add(2 * time.Minute)
	if n := s.tidy(); n != 1 || !p.done {
		t.Fatalf("closed %d, done=%v after popupMaxAge", n, p.done)
	}
}
