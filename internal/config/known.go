package config

import (
	"fmt"
	"hash/fnv"
	"regexp"
	"sort"
	"time"
)

// "I know": a lasting state that isn't ABA's to fix (Windows Defender
// switched off on purpose, another program holding a port a trap wanted)
// can be acknowledged once, and is then a quiet fact, not "Needs a look".
//
// The acknowledgement is tied to the state, not to time: it stays as long
// as that exact state does (HealthItem.State), and goes the moment the line
// is OK again or says something else. So anything new (Defender back on
// and then switched off again, real-time protection off where it was on,
// another antivirus switched off) is a problem again, whatever was
// acknowledged before. Windows Defender's is held a little longer
// (heldKeys): another state speaks again at once, but the acknowledgement
// itself only goes once Defender has really been on for ten minutes. Alerts are never touched by it: a program adding a
// Defender exclusion is an alert, and is raised as one.

// KnownState is one acknowledgement (State.Known).
type KnownState struct {
	State string    `json:"state"`
	Since time.Time `json:"since"`
	// Name and Detail are the line as it read when it was acknowledged
	// (English: the app shows its own words by Key and State).
	Name   string `json:"name,omitempty"`
	Detail string `json:"detail,omitempty"`
}

var (
	knownKeyRe   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)
	knownStateRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]{0,63}$`)
)

// ValidKnown reports whether key and state look like a HealthItem's Key
// and State (what the app and the CLI may pass).
func ValidKnown(key, state string) bool {
	return knownKeyRe.MatchString(key) && knownStateRe.MatchString(state)
}

var stickyKeys = map[string]bool{"netshield": true}

// heldKeys are acknowledgements a health check never drops: the line
// being OK, or reading another state, only means it isn't marked (another
// state speaks again). Windows Defender's: Windows' answers wobble around a
// reboot or an update, and one wrong reading used to drop "I know, it's on
// purpose" (the 12-10 PC pass). The service lets it go itself, with a line
// in its log saying why (DropKnown), once Defender's real-time protection
// has been read as on for a sustained time (the security log).
var heldKeys = map[string]bool{"defender": true}

// StateOf is a State for a line whose words are the only way to tell its
// states apart ("p-" and a short hash of them).
func StateOf(words string) string {
	h := fnv.New32a()
	h.Write([]byte(words))
	return fmt.Sprintf("p-%08x", h.Sum32())
}

// ApplyKnown marks the lines of health the person acknowledged (Known) and
// drops each acknowledgement whose line is OK now or says another state
// (but heldKeys': only DropKnown lets go of those).
// An acknowledgement whose line isn't there at all is kept (the check
// didn't run this time: a feature off, a part still starting). It reports
// whether known changed.
func ApplyKnown(health []HealthItem, known map[string]KnownState) bool {
	changed := false
	for i := range health {
		h := &health[i]
		h.Known = false
		if h.Key == "" {
			continue
		}
		k, ok := known[h.Key]
		switch {
		case !ok:
		case h.OK && stickyKeys[h.Key]:
		case heldKeys[h.Key] && (h.OK || h.State != k.State):
		case h.OK || h.State != k.State:
			delete(known, h.Key)
			changed = true
		default:
			h.Known = true
		}
	}
	return changed
}

// DropKnown lets go of the acknowledgement with key (one of heldKeys, for
// a real reason the caller logs), and marks its lines again. It reports
// what there was.
func (st *State) DropKnown(key string) (KnownState, bool) {
	k, ok := st.Known[key]
	if ok {
		st.Unknow(key)
	}
	return k, ok
}

// Know acknowledges the line with key whose state is state, as it is in
// st.Health now. It reports false when there's no such line (it's OK
// now, or says another state: the page was out of date), and then changes
// nothing.
func (st *State) Know(key, state string, at time.Time) bool {
	for i := range st.Health {
		h := &st.Health[i]
		if h.Key != key || h.OK || h.State != state {
			continue
		}
		if st.Known == nil {
			st.Known = map[string]KnownState{}
		}
		st.Known[key] = KnownState{State: state, Since: at, Name: h.Name, Detail: h.Detail}
		h.Known = true
		return true
	}
	return false
}

// Unknow takes an acknowledgement back ("Tell me again"): the line is a
// problem again if it still isn't OK. It reports whether there was one.
func (st *State) Unknow(key string) bool {
	if _, ok := st.Known[key]; !ok {
		return false
	}
	delete(st.Known, key)
	for i := range st.Health {
		if st.Health[i].Key == key {
			st.Health[i].Known = false
		}
	}
	return true
}

// KnownList is st.Known in a stable order (oldest first).
func (st *State) KnownList() []KnownEntry {
	out := []KnownEntry{}
	for k, v := range st.Known {
		out = append(out, KnownEntry{Key: k, KnownState: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Since.Equal(out[j].Since) {
			return out[i].Since.Before(out[j].Since)
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// KnownEntry is one of State.Known with its key.
type KnownEntry struct {
	Key string `json:"key"`
	KnownState
}

// KnownChange records when a different warning was observed for a key.
// Never retain diagnostic text, account names or a guess about the cause.
type KnownChange struct {
	At      time.Time `json:"at"`
	Since   time.Time `json:"since"`
	Key     string    `json:"key"`
	Before  string    `json:"before"`
	Current string    `json:"current"`
}

// ReviewKnown keeps the comparison after ApplyKnown retires a superseded
// acknowledgement. A held acknowledgement can survive many identical reads.
func (st *State) ReviewKnown(health []HealthItem, at time.Time) {
	for _, h := range health {
		was, ok := st.Known[h.Key]
		if !ok || h.OK || h.State == was.State || !ValidKnown(h.Key, h.State) || !ValidKnown(h.Key, was.State) {
			continue
		}
		same := false
		for i := len(st.KnownChanges) - 1; i >= 0; i-- {
			last := st.KnownChanges[i]
			if last.Key == h.Key {
				same = last.Since.Equal(was.Since) && last.Current == h.State
				break
			}
		}
		if !same {
			st.KnownChanges = append(st.KnownChanges, KnownChange{At: at, Since: was.Since, Key: h.Key, Before: was.State, Current: h.State})
			if len(st.KnownChanges) > MaxProtectionEvents {
				st.KnownChanges = st.KnownChanges[len(st.KnownChanges)-MaxProtectionEvents:]
			}
		}
	}
	ApplyKnown(health, st.Known)
}
