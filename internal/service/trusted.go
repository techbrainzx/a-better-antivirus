package service

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// trustedNote is what an alert says once its program was trusted.
const trustedNote = "you trusted this program"

// closeTrusted answers the open alerts whose program you've trusted since
// some other way (the app's Trusted page, `aba ignore add`), and that only
// wait for that answer: nothing of theirs is frozen, cut off or isolated.
// Before, such an alert stayed open for good, and the app opened it again
// every time it started.
func closeTrusted(cfg *config.Config, st *config.State, list []*alerts.Alert) []string {
	var closed []string
	for _, a := range list {
		if !slices.Equal(alerts.Answers(a, st), []string{"trust"}) {
			continue
		}
		r, ok := trustedRule(cfg.Ignore, a)
		if !ok {
			continue
		}
		note := closedNote(r, a.ID)
		if _, err := updateAlert(a.ID, func(x *alerts.Alert) {
			if x.Status == "open" {
				x.Status, x.Note = "resolved", note
			}
		}); err == nil {
			closed = append(closed, a.ID)
		}
	}
	return closed
}

// updateAlert is alerts.Update (a test swaps it).
var updateAlert = alerts.Update

// CoveredLater is how an alert closed by what you said was yours on
// another alert begins: "covered by what you later said was yours
// (backup.ps1)". Never "you trusted this program": that wasn't the answer
// to this one (test beta.19: a Let it run alert closed as trusted after a
// restart, by the It's mine said on the next one).
const CoveredLater = "covered by what you later said was yours"

// closedNote is the note an alert (id) closed by rule r gets: "you trusted
// this program" when r was made from it, else what r is that covers it.
func closedNote(r config.IgnoreRule, id string) string {
	src := ""
	if i := strings.LastIndex(r.Note, "from alert "); i >= 0 {
		src, _, _ = strings.Cut(strings.TrimSpace(r.Note[i+len("from alert "):]), " ")
		src = strings.TrimSuffix(src, ",")
	}
	if src == "" || src == id {
		return trustedNote
	}
	what := filepath.Base(strings.ReplaceAll(r.Path, `\`, "/"))
	switch {
	case r.Script != "": // (a script host's rule: the script it pinned)
		what = filepath.Base(strings.ReplaceAll(r.Script, `\`, "/"))
	case r.Starter != "":
		what = filepath.Base(strings.ReplaceAll(r.Starter, `\`, "/"))
	}
	if what == "" || what == "." || strings.ContainsAny(what, "*?") {
		return CoveredLater
	}
	return CoveredLater + " (" + what + ")"
}

// trustedBy reports whether one of rules covers a's program for every bait
// it touched, going by what the alert recorded about it.
func trustedBy(rules []config.IgnoreRule, a *alerts.Alert) bool {
	_, ok := trustedRule(rules, a)
	return ok
}

// trustedRule is the rule of rules that covers a's program for every bait
// it touched (ok false: none).
func trustedRule(rules []config.IgnoreRule, a *alerts.Alert) (config.IgnoreRule, bool) {
	p := a.Process
	if p == nil || p.Image == "" {
		return config.IgnoreRule{}, false
	}
	for _, r := range rules {
		if !p.MatchesRule(r, p.SHA256) {
			continue
		}
		all := len(a.Baits) > 0
		for _, b := range a.Baits {
			all = all && (r.AccountID == "" || r.AccountID == b.AccountID) && (r.CoversBait(b.ID) || r.InFolders(b.Path))
		}
		if all {
			return r, true
		}
	}
	return config.IgnoreRule{}, false
}
