package engine

import (
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/origin"
	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
)

// looker reads through package safefile (see Engine.Examine): each file's
// facts once, its stamp through its own handle, baits never read.
type looker struct {
	examine func(path string, o safefile.Options, step time.Duration) (safefile.Facts, bool)
	until   time.Time
	seen    map[string]safefile.Facts
}

func newLooker(e *Engine, baits map[string]string, examine func(string, safefile.Options, time.Duration) (safefile.Facts, bool), until time.Time) *looker {
	return &looker{examine: examine, until: until, seen: map[string]safefile.Facts{}}
}

func (l *looker) facts(p string) (safefile.Facts, bool) {
	if f, ok := l.seen[p]; ok {
		return f, f.ID != "" && f.Bait == "" && !f.Missing
	}
	left := time.Until(l.until)
	if left <= 0 {
		return safefile.Facts{}, false
	}
	f, ok := l.examine(p, safefile.Options{ZoneOnly: true}, left)
	if !ok {
		f = safefile.Facts{}
	}
	l.seen[p] = f
	return f, f.ID != "" && f.Bait == "" && !f.Missing
}

func (l *looker) Mark(p string) (*origin.Origin, int) {
	f, ok := l.facts(p)
	if !ok {
		return nil, -1
	}
	return origin.FromZone(p, f.Zone), origin.ZoneOf(f.Zone)
}

func (l *looker) Born(p string) time.Time {
	f, _ := l.facts(p)
	return f.Created
}

func (l *looker) Size(p string) int64 {
	if f, ok := l.facts(p); ok {
		return f.Size
	}
	return -1
}

func (l *looker) Names(dir string) []string {
	if time.Until(l.until) <= 0 {
		return nil
	}
	d, err := safefile.OpenDir(dir)
	if err != nil {
		return nil
	}
	defer d.Close()
	names, _ := d.Readdirnames(maxNames)
	return names
}

func (l *looker) Lists(zip, name string, size int64) bool {
	f, ok := l.facts(zip)
	if !ok || time.Until(l.until) <= 0 {
		return false
	}
	r, err := safefile.OpenRead(zip)
	if err != nil {
		return false
	}
	defer r.Close()
	return origin.ZipLists(r, f.Size, name, size)
}
