package service

import (
	"context"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/engine"
	"github.com/vulnix0x4/a-better-antivirus/internal/netrec"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// strikePoll is how often the watched programs' connections are looked at
// where the system doesn't say as they happen: lsof costs more on a Mac.
func strikePoll() time.Duration {
	if runtime.GOOS == "darwin" {
		return time.Second
	}
	return 400 * time.Millisecond
}

// strikeState is the watch's own (see initStrike).
type strikeState struct {
	mu      sync.Mutex
	polling bool
}

var strikes strikeState

// initStrike connects the engine's second strike to the network watch.
// Before the engine is configured.
func (s *server) initStrike() {
	classify.ScannerLog = s.log.Printf // (why your scanner wasn't covered: classify's scanner.go)
	s.eng.OnStrikeWatch = s.strikeWatch
	netrec.SetOnContact(func(c netrec.Contact) {
		// (Windows: every program's lookups are in the record, so a name
		// none of them looked up means it went straight to the address.)
		s.eng.Contacted(engine.Contact{At: c.At, PID: c.PID, Name: c.Name, Lookup: c.Lookup, Addr: c.Addr, Bare: !c.Lookup && c.Name == ""})
	})
	// The honey hosts (see the engine's honey.go): every lookup of one,
	// answered or not, with the program that made it (Windows).
	netrec.SetOnName(s.eng.HoneyName, func(at time.Time, pid uint32, name string) {
		s.eng.HoneyLookedUp(engine.HoneyLookup{At: at, PID: pid, Name: name, How: "lookup"})
	})
}

// strikeWatch is told when there's something to watch, or nothing any more.
func (s *server) strikeWatch(on bool) {
	netrec.WatchContacts(on)
	if !on {
		return // (the poll stops by itself)
	}
	strikes.mu.Lock()
	start := !strikes.polling
	strikes.polling = true
	strikes.mu.Unlock()
	if start {
		go s.safe("second strike watch", s.strikeLoop)
	}
}

// strikeLoop looks at the watched programs' connections until nothing is
// watched (see the top of this file). On Windows it only fills in while
// the network record isn't running.
func (s *server) strikeLoop() {
	defer func() {
		strikes.mu.Lock()
		strikes.polling = false
		strikes.mu.Unlock()
	}()
	var (
		names    = map[netip.Addr]string{} // the upload places' addresses, as ABA looked them up
		namesMu  sync.Mutex
		resolved time.Time
		told     = map[string]bool{} // pid|address: said already
		pids     []uint32
		round    int
	)
	resolve := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		got := map[netip.Addr]string{}
		for _, h := range baits.ResolvableHosts() {
			addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
			if err != nil {
				continue
			}
			for _, a := range addrs {
				got[a.Unmap()] = h
			}
		}
		namesMu.Lock()
		for a, h := range got {
			names[a] = h
		}
		namesMu.Unlock()
	}
	pollWhile(nil, strikePoll(), nil, func() bool {
		if !s.eng.Striking() {
			return false
		}
		if runtime.GOOS == "windows" && s.netRec.Running() {
			return true // the record says it all, as it happens
		}
		if time.Since(resolved) > 5*time.Minute {
			resolved = time.Now()
			go s.safe("second strike lookups", resolve)
		}
		if round%3 == 0 || len(pids) == 0 {
			pids = strikeTree(s.eng.Watched())
		}
		round++
		if len(pids) == 0 {
			return true
		}
		conns, err := procinfo.Connections(pids)
		if err != nil {
			return true
		}
		namesMu.Lock()
		for _, c := range conns {
			if !strings.HasPrefix(c.Proto, "tcp") || c.Remote == "" || c.State == "listening" || c.State == "LISTEN" {
				continue
			}
			ap, err := netip.ParseAddrPort(c.Remote)
			if err != nil {
				continue
			}
			// (Every connection, named or not: one by a scan under your
			// scanner's pass ends that pass, wherever to; the engine
			// weighs only the upload places' for a second strike.)
			name := names[ap.Addr().Unmap()]
			k := ap.String() + "|" + strconv.FormatUint(uint64(c.PID), 10)
			if told[k] {
				continue
			}
			if len(told) > 8192 {
				told = map[string]bool{} // (every connection is told now: kept small)
			}
			told[k] = true
			s.eng.Contacted(engine.Contact{At: time.Now(), PID: c.PID, Name: name, Addr: ap})
		}
		namesMu.Unlock()
		return true
	})
}

// strikeTree is the watched programs still running, and what they started
// (strikeDepth down), by PID.
func strikeTree(roots []procinfo.Ancestor) []uint32 {
	if len(roots) == 0 {
		return nil
	}
	snap, err := procinfo.Snapshot()
	if err != nil {
		return nil
	}
	return treeOf(roots, snap)
}

// treeOf is strikeTree's work on a snapshot: a root counts while it's the
// process it was (its start), a child only if it started after its parent
// (a PID reused since isn't one).
func treeOf(roots []procinfo.Ancestor, snap map[uint32]procinfo.Entry) []uint32 {
	kids := map[uint32][]procinfo.Entry{}
	for _, e := range snap {
		kids[e.PPID] = append(kids[e.PPID], e)
	}
	var out []uint32
	seen := map[uint32]bool{}
	type item struct {
		pid   uint32
		ct    int64
		depth int
	}
	var queue []item
	for _, r := range roots {
		if e, ok := snap[r.PID]; ok && (e.CreateTime == 0 || r.CreateTime == 0 || e.CreateTime == r.CreateTime) {
			queue = append(queue, item{r.PID, e.CreateTime, 0})
		}
	}
	for len(queue) > 0 {
		it := queue[0]
		queue = queue[1:]
		if seen[it.pid] {
			continue
		}
		seen[it.pid] = true
		out = append(out, it.pid)
		if it.depth >= 6 || len(out) >= 64 {
			continue
		}
		for _, k := range kids[it.pid] {
			if k.PID == it.pid || (it.ct != 0 && k.CreateTime != 0 && k.CreateTime < it.ct) {
				continue
			}
			queue = append(queue, item{k.PID, k.CreateTime, it.depth + 1})
		}
	}
	return out
}
