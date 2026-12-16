package baits

import (
	"sort"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Baits macOS doesn't let ABA plant yet.
//
// macOS 27 refuses some folders in ~/Library/Application Support to the
// installer, root or not (issue #102: "mkdir …/Exodus: operation not
// permitted"). That's its privacy protection, not something wrong with the
// install: the bait is left out for now, put on the waiting list
// (State.Waiting), and the service plants it by itself once macOS lets it,
// which is once it has Full Disk Access. Windows does the same to the baits
// in Documents when Controlled folder access is on, or when Documents isn't
// there (issue #116: see refused_windows.go). A waiting bait isn't a bait:
// no file of it exists, and nothing counts it as planted or watched.

// Wait puts bait spec on the waiting list after Create was refused with err
// (see Refused). What Create made of it is taken away first (Discard): only
// call it when that worked.
func Wait(st *config.State, spec Spec, u config.UserInfo, err error, now time.Time) {
	if st.Waiting == nil {
		st.Waiting = map[string]*config.WaitingBait{}
	}
	w := st.Waiting[spec.ID]
	if w == nil || w.Owner != u.SID {
		w = &config.WaitingBait{Since: now}
	}
	w.Name, w.Owner, w.Tried, w.Why = spec.Name, u.SID, now, err.Error()
	st.Waiting[spec.ID] = w
}

// Discard takes away what a Create that failed made of a bait (its files,
// the folders it made). It reports whether nothing of it is left: a bait
// that stays in part stays on record (and watched) instead of waiting.
func Discard(bs *config.BaitState, u config.UserInfo) bool {
	if bs == nil {
		return true
	}
	if len(bs.Files) > 0 {
		return Remove(bs, u) == nil
	}
	RemoveCreatedDirs(append([]string(nil), bs.CreatedDirs...), u)
	return true
}

// TidyWaiting drops from the waiting list what isn't waiting any more: a
// bait no longer chosen, planted since, or for someone ABA no longer
// protects.
func TidyWaiting(st *config.State, cfg *config.Config) {
	want := map[string]bool{}
	for _, b := range cfg.Baits {
		want[b.ID] = true
	}
	for id, w := range st.Waiting {
		if !want[id] || st.Baits[id] != nil || w == nil || w.Owner != cfg.User.SID {
			delete(st.Waiting, id)
		}
	}
	if len(st.Waiting) == 0 {
		st.Waiting = nil
	}
}

// PlantWaiting tries again to plant the waiting baits, in the order they
// were chosen (a fake browser before the wallet that lives inside it). It
// returns the names of those planted now, and what stopped the ones that
// aren't waited for any more: something other than macOS's protection is in
// the way now (a file of the person's own appeared there, say), which
// planting them during setup would have said too.
func PlantWaiting(st *config.State, cfg *config.Config, g *Gen, now time.Time) (planted, failed []string) {
	TidyWaiting(st, cfg)
	for _, b := range cfg.Baits {
		w := st.Waiting[b.ID]
		if w == nil {
			continue
		}
		spec, ok := SpecFor(b)
		if !ok || InstalledMarker(spec, cfg.User) != "" {
			delete(st.Waiting, b.ID) // the real app is installed since: no decoy for it
			continue
		}
		bs, err := Create(spec, cfg.User, g)
		switch {
		case err == nil:
			st.Baits[b.ID] = bs
			delete(st.Waiting, b.ID)
			planted = append(planted, spec.Name)
		case Refused(err) && Discard(bs, cfg.User):
			w.Tried, w.Why = now, err.Error()
		default:
			delete(st.Waiting, b.ID)
			if bs != nil && len(bs.Files) > 0 {
				// What was made of it stays on record, so it's watched and
				// taken away with the rest (as plantBaits keeps it).
				bs.Status, bs.StatusNote = "error", err.Error()
				st.Baits[b.ID] = bs
			}
			failed = append(failed, err.Error())
		}
	}
	if len(st.Waiting) == 0 {
		st.Waiting = nil
	}
	return planted, failed
}

// WaitingNames are the names of the waiting baits, sorted.
func WaitingNames(st *config.State) []string {
	var out []string
	if st == nil {
		return nil
	}
	for _, w := range st.Waiting {
		if w != nil {
			out = append(out, w.Name)
		}
	}
	sort.Strings(out)
	return out
}
