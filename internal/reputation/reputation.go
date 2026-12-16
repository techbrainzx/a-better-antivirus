// Package reputation combines and formats saved file reputation results by SHA-256.
package reputation

import (
	"fmt"
	"strings"
	"time"
)

// Where a lookup's answer came from.
const (
	SourceCymru      = "cymru"
	SourceCIRCL      = "circl"
	SourceVirusTotal = "virustotal"
)

// What a source said about a file. The order is how much it matters (see
// Combine): malware first.
const (
	// StateMalware: known malware (Team Cymru lists it, CIRCL has it on a
	// list of known malware, or several of VirusTotal's engines flag it).
	StateMalware = "malware"
	// StateFlagged: a few of VirusTotal's engines flag it (fewer than
	// FlaggedBelow): often a false alarm, worth a look.
	StateFlagged = "flagged"
	// StateKnown: known and not flagged (CIRCL lists it as a file of
	// published software; VirusTotal's engines don't flag it).
	StateKnown = "known"
	// StateUnknown: the source has never seen it.
	StateUnknown = "unknown"
	// StateFailed: couldn't ask (offline, no answer in time, refused).
	StateFailed = "failed"
)

// FlaggedBelow: this many of VirusTotal's engines (or more) calling a file
// malicious make it known malware; fewer only "flagged".
const FlaggedBelow = 5

// Answer is one source's answer about one file.
type Answer struct {
	Source string `json:"source"`
	State  string `json:"state"`
	// Percent (Team Cymru): the share of the antivirus engines it checks
	// with that detect the file.
	Percent int `json:"percent,omitempty"`
	// Detected, Suspicious and Engines (VirusTotal): engines that call it
	// malicious, suspicious, and all that gave an answer.
	Detected   int `json:"detected,omitempty"`
	Suspicious int `json:"suspicious,omitempty"`
	Engines    int `json:"engines,omitempty"`
	// Analysing (VirusTotal): it has the file but hasn't finished looking
	// at it (just uploaded): check again in a few minutes.
	Analysing bool `json:"analysing,omitempty"`
	// Label: VirusTotal's threat name ("trojan.lumma/stealer"); CIRCL: the
	// product the file belongs to, or the list of known malware it's on.
	// The source's own words: text only.
	Label     string    `json:"label,omitempty"`
	FirstSeen time.Time `json:"firstSeen,omitzero"`
	LastSeen  time.Time `json:"lastSeen,omitzero"`
	// Why (failed): what went wrong, in words.
	Why string    `json:"why,omitempty"`
	At  time.Time `json:"at"`
}

// Result is everything known about one file's fingerprint: what each
// source said, and the verdict they come to together.
type Result struct {
	SHA256  string   `json:"sha256"`
	Verdict string   `json:"verdict"` // one of the State* values (Combine)
	Answers []Answer `json:"answers"`
	// Uploaded: when the person sent the file to VirusTotal (from ABA).
	Uploaded time.Time `json:"uploaded,omitzero"`
}

// Answer is r's answer from source (nil: not asked yet).
func (r *Result) Answer(source string) *Answer {
	if r == nil {
		return nil
	}
	for i := range r.Answers {
		if r.Answers[i].Source == source {
			return &r.Answers[i]
		}
	}
	return nil
}

// Set puts a in r, in place of an earlier answer from the same source, and
// works the verdict out again. A failed answer doesn't replace one that
// worked: the earlier answer still stands.
func (r *Result) Set(a Answer) {
	for i := range r.Answers {
		if r.Answers[i].Source == a.Source {
			if a.State == StateFailed && r.Answers[i].State != StateFailed {
				return
			}
			r.Answers[i] = a
			r.Verdict = Combine(r.Answers)
			return
		}
	}
	r.Answers = append(r.Answers, a)
	sortAnswers(r.Answers)
	r.Verdict = Combine(r.Answers)
}

func sortAnswers(as []Answer) {
	rank := map[string]int{SourceVirusTotal: 0, SourceCymru: 1, SourceCIRCL: 2}
	for i := 1; i < len(as); i++ {
		for j := i; j > 0 && rank[as[j].Source] < rank[as[j-1].Source]; j-- {
			as[j], as[j-1] = as[j-1], as[j]
		}
	}
}

// Combine is the verdict of answers together: the most serious one any
// source gave (malware, then flagged, known, unknown), or failed when no
// source could be asked.
func Combine(answers []Answer) string {
	best := ""
	for _, a := range answers {
		if stateRank(a.State) > stateRank(best) {
			best = a.State
		}
	}
	if best == "" {
		return StateFailed
	}
	return best
}

func stateRank(s string) int {
	switch s {
	case StateMalware:
		return 5
	case StateFlagged:
		return 4
	case StateKnown:
		return 3
	case StateUnknown:
		return 2
	case StateFailed:
		return 1
	}
	return 0
}

// Merge puts the results in add into list (one per fingerprint), answer by
// answer, and returns the list.
func Merge(list []Result, add ...Result) []Result {
	for _, n := range add {
		found := false
		for i := range list {
			if list[i].SHA256 == n.SHA256 {
				for _, a := range n.Answers {
					list[i].Set(a)
				}
				if !n.Uploaded.IsZero() {
					list[i].Uploaded = n.Uploaded
				}
				found = true
				break
			}
		}
		if !found {
			n.Answers = append([]Answer(nil), n.Answers...)
			sortAnswers(n.Answers)
			n.Verdict = Combine(n.Answers)
			list = append(list, n)
		}
	}
	return list
}

// Find is the result for sha256 in list (nil: none).
func Find(list []Result, sha256 string) *Result {
	for i := range list {
		if list[i].SHA256 == sha256 {
			return &list[i]
		}
	}
	return nil
}

// SourceName is what a source is called in words.
func SourceName(source string) string {
	switch source {
	case SourceCymru:
		return "Team Cymru"
	case SourceCIRCL:
		return "CIRCL hashlookup"
	case SourceVirusTotal:
		return "VirusTotal"
	}
	return source
}

// Line is one answer in words, for the report and the terminal:
// "Known malware: detected by 97% of antiviruses (Team Cymru)".
func (a Answer) Line() string {
	src := SourceName(a.Source)
	switch a.State {
	case StateMalware:
		switch {
		case a.Source == SourceVirusTotal:
			return "Known malware: " + vtCount(a) + vtExtra(a)
		case a.Percent > 0:
			return fmt.Sprintf("Known malware: detected by %d%% of antiviruses (%s)", a.Percent, src)
		case a.Label != "":
			return "Known malware: on " + Clean(a.Label) + "'s list (" + src + ")"
		}
		return "Known malware (" + src + ")"
	case StateFlagged:
		return "A few antiviruses flag it: " + vtCount(a) + vtExtra(a)
	case StateKnown:
		if a.Source == SourceVirusTotal {
			return "No antivirus on VirusTotal flags it (0 of " + fmt.Sprint(a.Engines) + ")" + vtExtra(a)
		}
		if a.Label != "" {
			return "Known file of published software (" + src + ": " + Clean(a.Label) + ")"
		}
		return "Known file of published software (" + src + ")"
	case StateUnknown:
		if a.Analysing {
			return "VirusTotal has it and is still looking at it: check again in a few minutes"
		}
		return "Not known to " + src + " yet"
	case StateFailed:
		if a.Why != "" {
			return "Couldn't check with " + src + ": " + a.Why
		}
		return "Couldn't check with " + src
	}
	return src + ": " + a.State
}

func vtCount(a Answer) string {
	return fmt.Sprintf("%d of %d antiviruses on VirusTotal flag it", a.Detected, a.Engines)
}

func vtExtra(a Answer) string {
	var parts []string
	if a.Label != "" {
		parts = append(parts, Clean(a.Label))
	}
	if !a.FirstSeen.IsZero() {
		parts = append(parts, "first seen "+a.FirstSeen.UTC().Format("2006-01-02"))
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

// Line is r's verdict in one line: the most telling answer's words, or that
// it's not known anywhere it was looked up.
func (r *Result) Line() string {
	if r == nil || len(r.Answers) == 0 {
		return "Not looked up yet"
	}
	if r.Verdict == StateUnknown {
		for _, a := range r.Answers {
			if a.State == StateUnknown && a.Analysing {
				return a.Line()
			}
		}
		var asked []string
		for _, a := range r.Answers {
			if a.State == StateUnknown {
				asked = append(asked, SourceName(a.Source))
			}
		}
		return "Not known anywhere yet (" + strings.Join(asked, ", ") + ")"
	}
	if r.Verdict == StateFailed {
		return "Couldn't check: no answer from " + sourceList(r.Answers) + " (offline?)"
	}
	for _, a := range r.Answers {
		if a.State == r.Verdict {
			return a.Line()
		}
	}
	return r.Verdict
}

func sourceList(as []Answer) string {
	var names []string
	for _, a := range as {
		names = append(names, SourceName(a.Source))
	}
	return strings.Join(names, " or ")
}

// Clean is a source's own words made safe to show as one short line: no
// control or invisible characters, at most 80 characters.
func Clean(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= 80 {
			b.WriteString("…")
			break
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || (r >= 0x200b && r <= 0x200f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2060 && r <= 0x2069) || r == 0xfeff {
			continue
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}
