package classify

import (
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// A rule pinned to a command, refused because a folder of the person's own
// on its PATH now puts a program before a system one that wasn't there, or
// was different, when "It's mine" was said (Linux, start_linux.go): the
// alert says which (ShadowMiss).

type shadowMissed struct {
	name, dir string
	at        time.Time
}

var shadowMisses = struct {
	mu sync.Mutex
	m  map[uint32]shadowMissed
}{m: map[uint32]shadowMissed{}}

// noteShadowMiss keeps that pid's rule was refused for the program at p.
func noteShadowMiss(pid uint32, p, home string) {
	dir := filepath.Dir(p)
	if home != "" && (dir == home || strings.HasPrefix(dir, strings.TrimSuffix(home, "/")+"/")) {
		dir = "~" + strings.TrimPrefix(dir, strings.TrimSuffix(home, "/"))
	}
	now := time.Now()
	shadowMisses.mu.Lock()
	defer shadowMisses.mu.Unlock()
	for k, v := range shadowMisses.m {
		if now.Sub(v.at) > 2*time.Minute {
			delete(shadowMisses.m, k)
		}
	}
	shadowMisses.m[pid] = shadowMissed{name: shortName(filepath.Base(p), 64), dir: shortName(dir, 120), at: now}
}

// ShadowMiss is why a rule pinned to pid's command didn't cover it, when
// that was a program on its PATH added or changed since "It's mine" (nil
// otherwise): Kind pathShadow, What its name, Now its folder.
func (c *Classifier) ShadowMiss(pid uint32) *BackupDiff {
	shadowMisses.mu.Lock()
	defer shadowMisses.mu.Unlock()
	m, ok := shadowMisses.m[pid]
	if !ok || time.Since(m.at) > 2*time.Minute {
		return nil
	}
	return &BackupDiff{Kind: "pathShadow", What: m.name, Now: m.dir}
}

// clearShadowMiss forgets an earlier refusal of pid's (a look that follows
// says its own).
func clearShadowMiss(pid uint32) {
	shadowMisses.mu.Lock()
	delete(shadowMisses.m, pid)
	shadowMisses.mu.Unlock()
}

// shortName is s cut to at most n characters, "…" marking a cut (a name or
// folder the alert shows).
func shortName(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
