package trust

import (
	"sort"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Suggestion is a program that read baits: every alert about the same
// program folded into one rule (the narrowest one, see Rule), covering every
// bait it was seen reading.
type Suggestion struct {
	// ID names the program: the same program gives the same ID for as long
	// as its alerts are there.
	ID    string
	Rule  config.IgnoreRule
	Count int
	Tier  config.Tier // the highest of its alerts
	Last  time.Time
	// Alerts are the IDs of its alerts, newest first.
	Alerts []string
	// Image is the program's file, as its newest alert names it (Rule.Path
	// may be a pattern).
	Image string
}

func programKey(r config.IgnoreRule) string {
	// Only bait IDs are folded together. Keep scripts, starters and where
	// the backup connected attached to their own suggestion.
	r.Baits = nil
	return r.ID()
}

// Suggest lists the programs that read baits (not tests) and could be
// trusted for good, minus the ones the rules already cover for every bait
// they read; the most frequent first. list is newest first.
func Suggest(list []*alerts.Alert, ignore []config.IgnoreRule) []Suggestion {
	byKey := map[string]*Suggestion{}
	var order []string
	for _, a := range list {
		if a.Test || a.Process == nil || a.Process.Image == "" || a.Kind != alerts.KindRead {
			continue
		}
		r, why := Rule(a)
		if why != "" {
			continue // can't be trusted permanently (script host without a command line, a sweep…)
		}
		key := programKey(r)
		s := byKey[key]
		if s == nil {
			s = &Suggestion{ID: key, Rule: r, Tier: a.Tier, Image: a.Process.Image}
			byKey[key] = s
			order = append(order, key)
		} else {
			for _, b := range r.Baits {
				if !s.Rule.CoversBait(b) {
					s.Rule.Baits = append(s.Rule.Baits, b)
				}
			}
		}
		if a.Tier.Rank() > s.Tier.Rank() {
			s.Tier = a.Tier
		}
		s.Count++
		s.Alerts = append(s.Alerts, a.ID)
		if a.Time.After(s.Last) {
			s.Last = a.Time
		}
	}
	var out []Suggestion
	for _, key := range order {
		s := byKey[key]
		if !Covered(s.Rule, ignore) {
			out = append(out, *s)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	return out
}

// Covered reports whether rules already trust r's program for every bait r
// names.
func Covered(r config.IgnoreRule, rules []config.IgnoreRule) bool {
	for _, x := range rules {
		if !x.SameProgram(r) {
			continue
		}
		if len(x.Baits) == 0 {
			return true
		}
		ok := len(r.Baits) > 0
		for _, b := range r.Baits {
			ok = ok && x.CoversBait(b)
		}
		if ok {
			return true
		}
	}
	return false
}

// StrictCheck lists the programs that switching to Strict would start
// freezing: the ones that read baits and were only warned about, for an
// alert Strict freezes for (a suspicious reader, not frozen then). Each is
// one program (all its alerts folded, see Suggest), minus the ones already
// trusted, the ones that can't be trusted for good from an alert, and the
// ones whose file is gone (exists says; nil: all are there). list is newest
// first, as alerts.List gives it.
func StrictCheck(list []*alerts.Alert, ignore []config.IgnoreRule, exists func(path string) bool) []Suggestion {
	strict, _ := config.PresetByID("strict")
	var warned []*alerts.Alert
	for _, a := range list {
		if config.Has(strict.Responses[a.Tier], config.ActionFreeze) && !a.Did(config.ActionFreeze) {
			warned = append(warned, a)
		}
	}
	var out []Suggestion
	for _, s := range Suggest(warned, ignore) {
		if exists == nil || exists(s.Image) {
			out = append(out, s)
		}
	}
	return out
}

// Skipped is an alert "It's mine" can't trust for good, and why.
type Skipped struct {
	ID      string `json:"id"`
	Program string `json:"program"`
	Why     string `json:"why"`
}

// Several is "It's mine" on several alerts at once: for each one that can
// be trusted for good, the very rule Rule makes for it alone (rules, in the
// order of list, with trusted its alerts); the others are skipped, with why.
func Several(list []*alerts.Alert) (rules []config.IgnoreRule, trusted []string, skipped []Skipped) {
	for _, a := range list {
		r, why := Rule(a)
		if why != "" {
			prog := ""
			if a.Process != nil {
				prog = a.ExeName()
			}
			skipped = append(skipped, Skipped{ID: a.ID, Program: prog, Why: why})
			continue
		}
		rules = append(rules, r)
		trusted = append(trusted, a.ID)
	}
	return rules, trusted, skipped
}
