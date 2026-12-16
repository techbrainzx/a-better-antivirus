package engine

import (
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
)

// Decoys being retired (Mac re-check 2026-12-15, row 2): ABA said "Discord is
// installed: retiring its decoy", waited for Discord to close (the service's
// RetireDecoy), and 45 s later froze the real Discord, critical, because it
// read that same decoy again while macOS was dropping file events: the
// "read while the watch was partly blind" rule (NoteGuardsDegraded) and the
// flood rule (NoteFlood) take any warning-tier reader as hostile.
//
// From the moment ABA has decided to retire a decoy because the genuine app
// is installed, a read of THAT decoy by THAT genuine app (the same program
// file, and still a DecoyOwner verdict: signed by the decoy's vendor,
// installed in its place, classify.Classify) is the app at home in its own
// data, however late or blind the event: never a catch for those two rules.
// Nothing wider: another program reading the decoy, the same app reading
// another bait, or a copy of the app run from elsewhere (no DecoyOwner
// verdict) is judged as before.
//
// What a stealer would have to be to fit: the vendor's genuinely signed app,
// at the vendor's install place, after ABA already retired that decoy for it.

// retiringFor is how long a decision to retire a decoy covers its app's reads
// of it: the service retires it once the app has closed, which can take a
// day of the app staying open.
const retiringFor = 48 * time.Hour

type retiringMark struct {
	image string // lower-cased program file of the genuine app
	at    time.Time
}

// noteRetiring records that baitID is being retired because image, the
// genuine app, read it.
func (e *Engine) noteRetiring(baitID, image string) {
	if baitID == "" || image == "" {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.retiring == nil {
		e.retiring = map[string]retiringMark{}
	}
	e.retiring[baitID] = retiringMark{image: strings.ToLower(image), at: time.Now()}
}

// retiringRead reports whether v, image's read of baitID, is the genuine app
// reading the very decoy ABA already decided to retire for it.
func (e *Engine) retiringRead(v classify.Verdict, image, baitID string) bool {
	if !v.DecoyOwner || v.Host || image == "" {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	m, ok := e.retiring[baitID]
	return ok && time.Since(m.at) < retiringFor && m.image == strings.ToLower(image)
}
