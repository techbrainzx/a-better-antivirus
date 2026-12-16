package engine

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// HoneyLookup is a program's lookup of (or connection to) a name, as a
// watcher saw it.
type HoneyLookup struct {
	At      time.Time
	PID     uint32
	Created int64 // its start, when the watcher knows it (0: looked up now)
	Name    string
	How     string // "lookup", "netshield" or "start" (see detect.Honey)
	// Image: its program, when the watcher knows it (a program started
	// with the name on its command line: it may have exited by the time
	// it's weighed, and is judged as one that had, by its start).
	Image string
}

// honeyZone is one fake person's honey domain, and their planted decoys
// that name it (catalog ID -> bait ID).
type honeyZone struct {
	domain string
	baits  map[string]string
}

// configureHoney works out the honey domains and the decoys naming them
// from st. e.mu is held.
func (e *Engine) configureHoney(cfg *config.Config, st *config.State) {
	e.honeyZones, e.honeyPaths = nil, map[string]string{}
	zones := map[string]*honeyZone{}
	zone := func(p map[string]string) *honeyZone {
		d := baits.HoneyDomainOf(p)
		if d == "" {
			return nil
		}
		if zones[d] == nil {
			zones[d] = &honeyZone{domain: d, baits: map[string]string{}}
			e.honeyZones = append(e.honeyZones, zones[d])
		}
		return zones[d]
	}
	carries := map[string]bool{}
	for _, id := range baits.HoneyCarriers() {
		carries[id] = true
	}
	primary := zone(st.Persona)
	for id, bs := range st.Baits {
		cat := config.CatalogBaitID(id)
		if !carries[cat] || bs == nil || bs.Status == "retired" || len(bs.Files) == 0 {
			continue
		}
		z := primary
		if cat != id && bs.Owner != "" && bs.Owner != cfg.User.SID {
			z = zone(st.Accounts[bs.Owner].Persona)
		}
		if z == nil {
			continue
		}
		z.baits[cat] = id
		e.honeyPaths[id] = bs.Files[0].Path
	}
	var doms []string
	for _, z := range e.honeyZones {
		if len(z.baits) > 0 {
			doms = append(doms, z.domain)
		}
	}
	e.honeyDoms.Store(&doms)
}

// HoneyDomains are this install's honey domains (for the watchers: the
// names under them are what they tell HoneyLookedUp about).
func (e *Engine) HoneyDomains() []string {
	if d := e.honeyDoms.Load(); d != nil {
		return append([]string(nil), *d...)
	}
	return nil
}

// HoneyName reports whether name is a honey host with a decoy naming it
// planted. Quick (no lock): a watcher's callback calls it for every lookup.
func (e *Engine) HoneyName(name string) bool {
	if d := e.honeyDoms.Load(); d != nil {
		for _, dom := range *d {
			if baits.IsHoneyName(name, dom) {
				return true
			}
		}
	}
	return false
}

// honeyBait is the decoy that names host (bait ID, a file of it).
func (e *Engine) honeyBait(host string) (string, string, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, z := range e.honeyZones {
		if !baits.IsHoneyName(host, z.domain) {
			continue
		}
		for _, cat := range baits.HoneyBaitsFor(host, z.domain) {
			if id, ok := z.baits[cat]; ok {
				return id, e.honeyPaths[id], true
			}
		}
	}
	return "", "", false
}

// HoneyLookedUp is told a program looked up (or connected to) a name. It's
// quick: a honey host is looked into in the background.
func (e *Engine) HoneyLookedUp(h HoneyLookup) {
	if h.PID == 0 || h.PID == e.SelfPID {
		return
	}
	h.Name = strings.TrimSuffix(strings.ToLower(h.Name), ".")
	bait, path, ok := e.honeyBait(h.Name)
	if !ok {
		return
	}
	if h.At.IsZero() {
		h.At = time.Now()
	}
	if !e.honeyOnce(h.PID, h.Name, h.At) {
		return
	}
	go func() {
		defer func() {
			if r := recover(); r != nil {
				e.Ops.Logf("PANIC weighing a honey host lookup: %v", r)
			}
		}()
		e.honeyLookup(h, bait, path)
	}()
}

// honeyOnce: a program's lookups of one name are weighed once a minute (a
// resolver asks again for each address kind, a program retries).
func (e *Engine) honeyOnce(pid uint32, name string, at time.Time) bool {
	e.bareMu.Lock()
	defer e.bareMu.Unlock()
	if e.honeySeen == nil || len(e.honeySeen) > 1024 {
		e.honeySeen = map[string]time.Time{}
	}
	k := fmt.Sprintf("%d|%s", pid, name)
	if last, ok := e.honeySeen[k]; ok && at.Sub(last) < time.Minute && at.Sub(last) > -time.Minute {
		return false
	}
	e.honeySeen[k] = at
	return true
}

// honeyLookup is HoneyLookedUp's work.
func (e *Engine) honeyLookup(h HoneyLookup, bait, path string) {
	h.Name = strings.TrimSuffix(strings.ToLower(h.Name), ".")
	ct := e.Ops.CreateTime(h.PID)
	exited := false
	var image string
	if ct == 0 || (h.Created != 0 && ct != h.Created) {
		// It has ended (or its number is another program's by now). A tool
		// a script runs at a honey host (curl, nc) is over in milliseconds,
		// often before this runs: the record of process starts still knows
		// which program it was, and what started it, which is judged and
		// frozen the way the reader of a bait that has exited is. Not on
		// record: nothing to go by, nothing is done.
		rct, rimg := e.Ops.StartOf(h.PID, h.At)
		if rct == 0 || rimg == "" || (h.Created != 0 && rct != h.Created) {
			// (Not on record: the watcher's own word, when it said which
			// program, started when.)
			if h.Created == 0 || h.Image == "" {
				e.Ops.Logf("honey host %s looked up by pid %d, which had ended, and ABA's record of program starts doesn't know it: left", h.Name, h.PID)
				return
			}
			rct, rimg = h.Created, h.Image
		}
		ct, image, exited = rct, rimg, true
	} else {
		var err error
		if image, err = e.Ops.ImagePath(h.PID); err != nil {
			image = ""
		}
	}
	if image == "" || e.isOwn(h.PID, ct) { // (ABA by its process, never a file like ABA's: part E)
		return
	}
	if indexer(image) {
		e.Ops.Logf("honey host %s looked up by %s (pid %d): the system's search, left alone", h.Name, filepath.Base(image), h.PID)
		return
	}
	e.mu.Lock()
	cls := e.classifier
	e.mu.Unlock()
	if cls == nil {
		return
	}
	sig := e.verifyRunning(h.PID, image)
	hy := &detect.Honey{Host: h.Name, Bait: bait, How: h.How}
	if root, rootImage, ok := e.browserOf(cls, h.PID, image, sig); ok {
		if exited {
			// (A browser's, ended: never frozen, nor what started it.)
			e.Ops.Logf("honey host %s looked up by the browser %s (pid %d), which has ended: left alone", h.Name, filepath.Base(image), h.PID)
			return
		}
		hy.Driver = e.honeyDriver(cls, root, rootImage)
		if hy.Driver == "" {
			e.Ops.Logf("honey host %s looked up by the browser %s (pid %d) with nobody known to drive it (a page or its own prediction): left alone", h.Name, filepath.Base(image), h.PID)
			return
		}
		e.honeyBrowser(h, hy, root, rootImage, sig)
		return
	}
	e.Ops.Logf("honey host %s looked up by %s (pid %d): judged like a read of %s", h.Name, filepath.Base(image), h.PID, bait)
	e.handle(&detect.Access{Time: h.At, Op: detect.OpHoney, Path: path, PID: h.PID, Created: ct, Image: image, Exited: exited, Honey: hy}, nil)
}

// browserOf: the genuine web browser pid is (or is part of: a browser's
// lookups are made by its network process), its main process and file.
func (e *Engine) browserOf(cls *classify.Classifier, pid uint32, image string, sig provenance.Result) (uint32, string, bool) {
	if !cls.WebBrowser(image, pid, sig) {
		return 0, "", false
	}
	root, rootImage := pid, image
	for i, a := range e.ancestors(pid) {
		if i >= 4 || a.Image == "" || !strings.EqualFold(filepath.Base(a.Image), filepath.Base(image)) {
			break
		}
		root, rootImage = a.PID, a.Image
	}
	return root, rootImage, true
}

// honeyDriver is who is driving the browser (its main process root) as far
// as ABA knows: "hidden-desktop" (ABA caught it put on one), "remote:<who>"
// (the remote-access watch sees a session live), "debug" (started to be
// driven by another program), "started:<file>" (started by a program
// nobody vouches for); "" for nobody known.
func (e *Engine) honeyDriver(cls *classify.Classifier, root uint32, rootImage string) string {
	ct := e.Ops.CreateTime(root)
	now := time.Now()
	e.mu.Lock()
	for _, k := range []string{fmt.Sprintf("p%d:%d", root, ct)} {
		if c := e.deskCases[k]; c != nil && now.Sub(c.last) <= 10*time.Minute {
			e.mu.Unlock()
			return "hidden-desktop"
		}
	}
	e.mu.Unlock()
	// (The same state the remote-session rule goes by: remotecut.go. "It
	// was me" for this session keeps it quiet, as it does for a bait.)
	if s, since, _, ok := e.remoteSession(rootImage); ok && !e.saidMine(s.Tool, since) {
		return "remote:" + s.Tool
	}
	for _, f := range procinfo.BrowserFlags(e.Ops.CommandLine(root)) {
		if procinfo.Driving(f) {
			return "debug"
		}
	}
	chain, _ := reportSure(e.ancestors(root)) // (no "started by" on the start reports' word)
	for i, a := range chain {
		if i >= 2 || a.Image == "" {
			break
		}
		if cls.UserWritable(a.Image) && !classify.ScriptHost(a.Image) && !e.ancestorSig(a).Valid && !e.isOwn(a.PID, a.CreateTime) {
			return "started:" + filepath.Base(a.Image)
		}
	}
	return ""
}

// honeyVerdict turns the verdict of a program that looked up a honey host
// (judged like a read of the decoy that names it) into the honey one.
func (e *Engine) honeyVerdict(v classify.Verdict, h *detect.Honey) classify.Verdict {
	e.mu.Lock()
	name := e.baitNames[h.Bait]
	e.mu.Unlock()
	mark := &classify.HoneyMark{Host: h.Host, Bait: h.Bait, BaitName: name, Driver: h.Driver}
	v.Honey = mark
	v.Host = false
	v.Reasons = append([]string{honeyWhy(mark)}, v.Reasons...)
	return v
}

func honeyBaitName(m *classify.HoneyMark) string {
	if m.BaitName != "" {
		return m.BaitName
	}
	return m.Bait
}

// honeyWhy says it in ABA's own words (the app says it in the person's
// language, from the mark).
func honeyWhy(m *classify.HoneyMark) string {
	why := fmt.Sprintf("It went for %s, a server named only in your %s bait. Only something that read the bait would know that name", m.Host, honeyBaitName(m))
	switch d := m.Driver; {
	case d == "hidden-desktop":
		why += ", and the browser was on a desktop you can't see"
	case strings.HasPrefix(d, "remote:"):
		why += ", and a remote session (" + strings.TrimPrefix(d, "remote:") + ") was live at the time"
	case d == "debug":
		why += ", and the browser was started to be driven by another program"
	case strings.HasPrefix(d, "started:"):
		why += ", and the browser was started by " + strings.TrimPrefix(d, "started:") + ", which nobody vouches for"
	}
	return why + ". If you didn't do this, someone may be using what was in it"
}

// honeyBrowser tells about a browser someone was driving when it went for
// a honey host. The browser is never frozen: it's likely the one you're
// using. During a live incoming remote session, the session is cut as for
// a bait opened during one (remotecut.go: the same rule, the same switch).
func (e *Engine) honeyBrowser(h HoneyLookup, hy *detect.Honey, root uint32, rootImage string, sig provenance.Result) {
	e.mu.Lock()
	name := e.baitNames[hy.Bait]
	off := e.cfg != nil && e.cfg.NoRemoteCut
	e.mu.Unlock()
	mark := &classify.HoneyMark{Host: hy.Host, Bait: hy.Bait, BaitName: name, Driver: hy.Driver}
	v := classify.Verdict{Tier: config.TierWarn, Honey: mark, Reasons: []string{honeyWhy(mark)}}
	var plan *remotePlan
	if strings.HasPrefix(hy.Driver, "remote:") {
		if s, _, byTool, ok := e.remoteSession(rootImage); ok {
			plan = &remotePlan{session: s, off: off || s.Unsure, reader: root}
			v.Tier, v.NoStop = config.TierCritical, true
			v.Remote = &classify.RemoteMark{Tool: s.Tool, Kind: s.Kind, From: s.From, Hosted: s.Hosted, Off: off, ByTool: byTool}
		}
	}
	now := time.Now()
	a := &alerts.Alert{ID: alerts.NewID(now), Time: now, Kind: alerts.KindRead, Tier: v.Tier, Verdict: v, Status: "open",
		Baits: []alerts.BaitHit{{ID: hy.Bait, Name: name, Path: hy.Host, Access: "honey", Time: h.At}}}
	a.Process = &alerts.Process{PID: root, Image: rootImage, Signature: sig, CreateTime: e.Ops.CreateTime(root)}
	a.Title = alerts.BrowserName(filepath.Base(rootImage)) + " went for a server only your " + honeyBaitName(mark) + " bait names"
	a.Summary = v.Reasons[0]
	e.Ops.Logf("honey host %s looked up by the browser %s (pid %d), driven (%s): told about", hy.Host, filepath.Base(rootImage), root, hy.Driver)
	if plan != nil {
		frozen, blocked := e.cutRemote(a, plan)
		if len(frozen) > 0 || len(blocked) > 0 {
			e.Ops.UpdateState(func(st *config.State) error {
				for _, p := range frozen {
					img, _ := e.Ops.ImagePath(p)
					st.Frozen = append(st.Frozen, config.FrozenProcess{PID: p, CreateTime: e.Ops.CreateTime(p), Image: img, AlertID: a.ID, Since: now})
				}
				for _, img := range blocked {
					if !st.IsBlocked(img) {
						st.Blocked = append(st.Blocked, config.BlockedProgram{Path: img, AlertID: a.ID, Since: now})
					}
				}
				return nil
			})
		}
		if len(frozen) > 0 {
			e.Ops.Hold(frozen)
		}
	}
	if err := e.Ops.SaveAlert(a); err != nil {
		e.Ops.Logf("save alert: %v", err)
	}
	e.tell(a)
}

// indexer: the system's search and indexing, which read files' text (the
// decoys' too) and never resolve what's in them.
func indexer(image string) bool {
	switch strings.TrimSuffix(strings.ToLower(filepath.Base(image)), ".exe") {
	case "searchindexer", "searchprotocolhost", "searchfilterhost", "mds", "mds_stores", "mdworker", "mdworker_shared", "corespotlightd",
		"tracker-miner-fs", "tracker-miner-fs-3", "tracker-extract", "tracker-extract-3", "localsearch-3", "localsearch-extractor-3", "baloo_file", "baloo_file_extractor":
		return true
	}
	return false
}
