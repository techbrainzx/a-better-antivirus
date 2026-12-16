package engine

import (
	"path/filepath"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Your scanner's signature, checked before its first scan.
//
// The first check of a big program's signature is slow (osquery's 100 MB
// osqueryd: 6-9 s on a Mac test computer). A scan typed after a restart of
// the service had ended by the time its first read was judged, so its code
// couldn't be checked and your scanner's pass didn't cover it: held again,
// after you had answered (Mac look on 4h, round 3). So the program of each
// "This is my scanner" rule is checked in the background, one at a time:
// when the service starts, when a rule is saved (both a Configure), and
// again before the check's cache would forget it. It is exactly the check
// the judgment makes (Ops.Verify) and its cache, keyed as it is: nothing is
// trusted that isn't, a changed file is checked afresh, and a scan that
// comes before this has finished is judged as before.

// scannerWarmDelay is how long after a Configure the check starts (the
// service's start comes first); scannerWarmEvery is how often it's done
// again while a rule is there (macOS keeps a check for 30 minutes).
var (
	scannerWarmDelay = 3 * time.Second
	scannerWarmEvery = 25 * time.Minute
)

type scannerWarm struct {
	mu      sync.Mutex
	paths   []string
	started bool
	kick    chan struct{}
}

// warmScanners notes the programs of cfg's scanner rules and has them
// checked (see above). Called by Configure.
func (e *Engine) warmScanners(cfg *config.Config) {
	if !e.WarmScanners || cfg == nil {
		return
	}
	var paths []string
	seen := map[string]bool{}
	for _, r := range cfg.Ignore {
		if r.Scanner && r.Path != "" && !seen[r.Path] {
			seen[r.Path] = true
			paths = append(paths, r.Path)
		}
	}
	w := &e.scanWarm
	w.mu.Lock()
	defer w.mu.Unlock()
	w.paths = paths
	if len(paths) == 0 {
		return
	}
	if !w.started {
		w.started = true
		w.kick = make(chan struct{}, 1)
		go e.scannerWarmLoop(w)
	}
	select {
	case w.kick <- struct{}{}:
	default:
	}
}

func (e *Engine) scannerWarmLoop(w *scannerWarm) {
	for {
		select {
		case <-w.kick:
			time.Sleep(scannerWarmDelay)
		case <-time.After(scannerWarmEvery):
		}
		w.mu.Lock()
		paths := append([]string(nil), w.paths...)
		w.mu.Unlock()
		for _, p := range paths {
			start := time.Now()
			r := e.Ops.Verify(p)
			e.Ops.Logf("your scanner %s: its signature checked ahead of its next scan (%s, %d ms)", filepath.Base(p), r.String(), time.Since(start).Milliseconds())
		}
	}
}
