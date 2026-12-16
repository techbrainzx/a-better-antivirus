package alerts

import (
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// ArchivePage holds one History window and the times immediately outside
// it. A week is incomplete only if it actually contains omitted records.
type ArchivePage struct {
	Items []*Alert
	// Nearby is used only for incident grouping across a page boundary.
	Nearby       []*Alert
	Newer, Older time.Time
	Incomplete   bool
}

// HistoryPage resumes after the exact last alert shown. A new arrival at
// the head cannot shift the cursor or silently replace a selected row.
func HistoryPage(after string) (ArchivePage, error) {
	p, context, err := historyWindow(after)
	if context != nil {
		p.Nearby = context()
	}
	return p, err
}

// LatestWindow reads the normal alert window and defers the neighboring
// reports to the full Home view. Other views do not need that extra I/O.
func LatestWindow() ([]*Alert, func() []*Alert, error) {
	p, context, err := historyWindow("")
	return p.Items, context, err
}

func historyWindow(after string) (ArchivePage, func() []*Alert, error) {
	all, err := ids()
	if err != nil {
		return ArchivePage{}, nil, err
	}
	dir := paths.AlertsDir()
	p, err := archiveAt(dir, all, after, Window)
	if err != nil || len(p.Items) == 0 || p.Newer.IsZero() && p.Older.IsZero() {
		return p, nil, err
	}
	return p, func() []*Alert { return p.nearby(dir, all) }, nil
}

func archiveAt(dir string, all []string, after string, limit int) (p ArchivePage, err error) {
	if after != "" {
		stale := errors.New("the history page changed")
		pos := slices.Index(all, after)
		if pos < 0 {
			return p, stale
		}
		// The suffix is random. Resolve the cursor in its entire second
		// using the same stable timestamp ordering as List, including ties.
		prefix := after[:strings.LastIndexByte(after, '-')+1]
		for pos > 0 && strings.HasPrefix(all[pos-1], prefix) {
			pos--
		}
		end := pos
		for end < len(all) && strings.HasPrefix(all[end], prefix) {
			end++
		}
		second, incomplete := readList(dir, all[pos:end], 0)
		i := slices.IndexFunc(second, func(a *Alert) bool { return a.ID == after })
		if i < 0 {
			return p, stale
		}
		p.Newer, p.Incomplete = second[i].Time, incomplete
		p.Items = second[i+1:]
		all = all[end:]
	}
	if need := limit + 1 - len(p.Items); need > 0 {
		rest, incomplete := readList(dir, all, need)
		p.Items = append(p.Items, rest...)
		p.Incomplete = p.Incomplete || incomplete
	}
	if len(p.Items) > limit {
		p.Older = p.Items[limit].Time
		p.Items = p.Items[:limit]
	}
	return p, nil
}

// The engine groups repeat hits less than two minutes apart. Only read
// adjacent seconds that could cross a cut. Never return these as page
// results, include them in counts, or group by a partial program identity.
func (p ArchivePage) nearby(dir string, all []string) []*Alert {
	first, last := p.Items[0].Time, p.Items[len(p.Items)-1].Time
	const span = 2 * time.Minute
	newer := !p.Newer.IsZero() && p.Newer.Sub(first) < span
	older := !p.Older.IsZero() && last.Sub(p.Older) < span
	if !newer && !older {
		return nil
	}
	seen := make(map[string]bool, len(p.Items))
	for _, a := range p.Items {
		seen[a.ID] = true
	}
	const layout = "20060102-150405"
	lo, hi := last.Add(-span).Format(layout), first.Add(span).Format(layout)
	start, end := last.Format(layout), first.Format(layout)
	var ids []string
	for _, id := range all {
		if len(id) < len(layout) || seen[id] {
			continue
		}
		second := id[:len(layout)]
		if (newer && second >= end && second <= hi) || (older && second >= lo && second <= start) {
			ids = append(ids, id)
		}
	}
	return listAt(dir, ids, 0)
}

// HistoryContext returns the same incident candidates as the History
// page containing id. Use one directory snapshot so arrivals while reading
// cannot move an older catch to another page.
func HistoryContext(id string) ([]*Alert, error) {
	all, err := ids()
	if err != nil {
		return nil, err
	}
	return historyContextAt(paths.AlertsDir(), all, id)
}

func historyContextAt(dir string, all []string, id string) ([]*Alert, error) {
	if id == "" || !slices.Contains(all, id) {
		return nil, errors.New("the history page changed")
	}
	after := ""
	for {
		page, err := archiveAt(dir, all, after, Window)
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(page.Items, func(a *Alert) bool { return a.ID == id }) {
			return slices.Concat(page.Items, page.nearby(dir, all)), nil
		}
		if page.Older.IsZero() || len(page.Items) == 0 {
			break
		}
		next := page.Items[len(page.Items)-1].ID
		if next == after {
			break
		}
		after = next
	}
	return nil, errors.New("the history page changed")
}
