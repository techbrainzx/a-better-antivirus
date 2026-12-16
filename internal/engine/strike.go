package engine

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strconv"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// The second strike.
//
// Some programs that open a bait are only told about, not frozen: a
// command typed at a terminal, a signed program, a trusted coding agent's
// command, a program ABA judged to be the person's own. That's right most
// of the time. But a program that opens a bait and then, minutes later at
// most, talks to the kind of place stealers send what they take to
// (Telegram's bot interface, Discord's servers, an anonymous file-drop
// site: the bait places file's "upload" list, see baits.UploadPlaces) has
// done both halves of stealing. That one is frozen and caught, like any
// stealer, with the internet cut the response says.
//
// The first strike is the warning (or the note): the reader, by its PID
// and start, is remembered for strikeKeep (noteFirstStrike). The second
// is what the network watchers report (Contacted): a name looked up, or a
// connection made, by that reader or by a program it started.
//
// Never a second strike: a program you trusted (the read is judged again,
// rules and all, when the contact comes: one that's trusted by then is
// left alone); a genuine web browser, or the genuine app of the place
// (Discord's own app to Discord), checked by signature, never by name; the
// coding agent's own process or the terminal's shell (only the command
// they ran was warned about); ABA itself.
//
// A connection straight to an internet address (no name looked up for
// it) on a port that isn't one of the usual ones is a weaker sign: some
// stealers do send what they take that way, but so do games, chat and
// remote-access tools. It never freezes: the warning is told about again,
// louder, saying what it did (Kind "direct").

// strikeKeep is how long after a warned read its program is watched. A
// run under your scanner's pass is watched for as long as it runs and its
// pass is on, however long the scan takes (pruneStrikes).
const strikeKeep = 10 * time.Minute

// strikeNow is the first strikes' clock (tests move it).
var strikeNow = time.Now

// strikeDepth is how far down from the warned reader a program it started
// still counts as its own.
const strikeDepth = 6

type strikeKey struct {
	pid uint32
	ct  int64
}

// firstStrike is a warned (or noted) bait read, remembered for strikeKeep.
type firstStrike struct {
	bait, baitName, path string
	image                string
	at                   time.Time
	alert                *alerts.Alert // the warning (shared with its incident: changed under e.mu)
	session              uint32        // the terminal's shell or the coding agent behind it (0: none)
	done                 map[string]bool
}

// Contact is something a program did on the network, as a watcher reports
// it (see the service's strike watch): a name looked up, or a connection.
type Contact struct {
	At  time.Time
	PID uint32
	// Name is the name it looked up (Lookup), or for a connection the name
	// the address was looked up as ("" if none is known).
	Name   string
	Lookup bool
	// Addr is the other end of a connection (TCP only).
	Addr netip.AddrPort
	// Bare: a connection to an address no lookup on this computer gave
	// (only where the system tells which lookups each program made).
	Bare bool
}

// noteFirstStrike remembers that the reader pid (started at ct) was only
// told about for opening baitID: see the top of this file. v is the
// verdict it got, a the alert.
func (e *Engine) noteFirstStrike(v classify.Verdict, pid uint32, ct int64, image, baitID, path string, a *alerts.Alert) {
	if ct == 0 || pid == 0 || pid == e.SelfPID || (v.Session.PID != 0 && v.Session.PID == pid) {
		return // (the shell itself, or the agent: what they run is judged, never they)
	}
	if v.Tier == config.TierCritical || v.Ignored || v.Builtin || v.DecoyOwner || v.Host || v.KeepRunning {
		return
	}
	now := strikeNow()
	e.mu.Lock()
	e.pruneStrikes(now)
	k := strikeKey{pid, ct}
	if e.strikes[k] == nil {
		if e.strikes == nil {
			e.strikes = map[strikeKey]*firstStrike{}
		}
		name := e.baitNames[baitID]
		if name == "" {
			name = baitID
		}
		e.strikes[k] = &firstStrike{bait: baitID, baitName: name, path: path, image: image, at: now, alert: a,
			session: v.Session.PID, done: map[string]bool{}}
	}
	n := len(e.strikes)
	e.mu.Unlock()
	e.strikeWatch(n)
}

// pruneStrikes forgets first strikes older than strikeKeep, but not a
// run still running under your scanner's pass: any contact by it must end
// that pass (scannerContacted), however long the scan. e.mu is held.
func (e *Engine) pruneStrikes(now time.Time) {
	for k, s := range e.strikes {
		if now.Sub(s.at) >= strikeKeep && !e.scannerPassOnLocked(k) {
			delete(e.strikes, k)
		}
	}
}

// strikeWatch tells the watchers whether there's anything to watch.
func (e *Engine) strikeWatch(n int) {
	on := n > 0
	if e.striking.Swap(on) != on && e.OnStrikeWatch != nil {
		e.OnStrikeWatch(on)
	}
}

// Watched lists the programs warned about lately (their PIDs and starts),
// for a watcher that looks at programs' connections itself: they and
// what they start are what Contacted is told about. Old ones are
// forgotten as it's called.
func (e *Engine) Watched() []procinfo.Ancestor {
	e.mu.Lock()
	e.pruneStrikes(strikeNow())
	out := make([]procinfo.Ancestor, 0, len(e.strikes))
	for k, s := range e.strikes {
		out = append(out, procinfo.Ancestor{PID: k.pid, CreateTime: k.ct, Image: s.image})
	}
	n := len(e.strikes)
	e.mu.Unlock()
	e.strikeWatch(n)
	return out
}

// Striking reports whether any program is watched for a second strike:
// a watcher that has nothing to do otherwise skips its work.
func (e *Engine) Striking() bool { return e.striking.Load() }

// Contacted is told what a program did on the network. It's quick (the
// watcher's own callback may call it): what could be a second strike is
// looked into in the background.
func (e *Engine) Contacted(c Contact) {
	if !e.striking.Load() || c.PID == 0 || c.PID == e.SelfPID {
		return
	}
	if e.scannerLive.Load() {
		// (Any contact by a scan under your scanner's pass ends it: see
		// scannerpass.go. Then weighed as below, like any.)
		go func() {
			defer func() {
				if r := recover(); r != nil {
					e.Ops.Logf("PANIC ending a scanner's pass: %v", r)
				}
			}()
			e.scannerContacted(c)
		}()
	}
	place, ok := baits.UploadPlaceFor(c.Name)
	if !ok && !(c.Bare && !c.Lookup && oddPort(c.Addr.Port()) && publicAddr(c.Addr.Addr())) {
		return
	}
	if c.At.IsZero() {
		c.At = time.Now()
	}
	if !ok && !e.bareOnce(c.PID, c.At) {
		return // (a program making many such connections is weighed once in a while, not for each)
	}
	go func() {
		defer func() {
			if r := recover(); r != nil {
				e.Ops.Logf("PANIC weighing a second strike: %v", r)
			}
		}()
		e.contacted(c, place, ok)
	}()
}

// bareOnce reports whether a connection straight to an address by pid at
// at is worth weighing: once per program every half minute. A torrent
// client makes hundreds.
func (e *Engine) bareOnce(pid uint32, at time.Time) bool {
	e.bareMu.Lock()
	defer e.bareMu.Unlock()
	if e.bareSeen == nil || len(e.bareSeen) > 4096 {
		e.bareSeen = map[uint32]time.Time{}
	}
	if last, ok := e.bareSeen[pid]; ok && at.Sub(last) < 30*time.Second && at.Sub(last) > -30*time.Second {
		return false
	}
	e.bareSeen[pid] = at
	return true
}

// contacted is Contacted's work: c could be a second strike (an upload
// place when known, else a bare address on an odd port).
func (e *Engine) contacted(c Contact, place baits.UploadPlace, known bool) {
	ct := e.Ops.CreateTime(c.PID)
	if ct == 0 {
		return // gone already, or never known: nothing to tie it to
	}
	key, fs := e.firstStrikeOf(c.PID, ct)
	if fs == nil {
		return
	}
	image, err := e.Ops.ImagePath(c.PID)
	if err != nil || image == "" || e.ownPID(c.PID) {
		return
	}
	e.mu.Lock()
	cls := e.classifier
	e.mu.Unlock()
	if cls == nil {
		return
	}
	sig := e.verifyRunning(c.PID, image)
	if cls.WebBrowser(image, c.PID, sig) {
		e.Ops.Logf("second strike: %s (pid %d) is a browser: its talk to %s is its own", filepath.Base(image), c.PID, c.Name)
		return
	}
	if known {
		for _, app := range place.Apps {
			if cls.GenuineApp(image, e.baitRef(app), sig) {
				e.Ops.Logf("second strike: %s (pid %d) is the genuine app of %s", filepath.Base(image), c.PID, place.ID)
				return
			}
		}
	}
	if c.PID != key.pid {
		// A program it started, that you trusted (your own bot), is yours
		// to run: judged as if it had opened the bait itself.
		ref := e.baitRef(fs.bait)
		ref.Path = fs.path
		if v := cls.Final(image, c.PID, ref, sig); v.Ignored {
			e.Ops.Logf("second strike: %s (pid %d) is trusted (%s)", filepath.Base(image), c.PID, joinReasons(v))
			return
		}
	}
	what := place.ID
	if !known {
		what = "direct:" + c.Addr.String()
	}
	e.mu.Lock()
	if fs.done[what] || (!known && len(fs.done) > 8) {
		e.mu.Unlock()
		return
	}
	fs.done[what] = true
	e.mu.Unlock()

	host := c.Name
	if host == "" || !known {
		host = c.Addr.String()
	}
	by := ""
	target, targetCT, targetImage := key.pid, key.ct, fs.image
	if c.PID != key.pid {
		by = filepath.Base(image)
		if e.Ops.CreateTime(key.pid) != key.ct {
			// The reader has exited: what it started is what's left.
			target, targetCT, targetImage, by = c.PID, ct, image, ""
		}
	}
	if !known {
		e.raiseDirect(key, fs, c, by)
		return
	}
	if e.isFrozen(target, targetCT) {
		return
	}
	e.Ops.Logf("second strike: %s (pid %d) opened %s, then %s (pid %d) contacted %s (%s)", filepath.Base(fs.image), key.pid, fs.bait, filepath.Base(image), c.PID, place.ID, host)
	e.handle(&detect.Access{Time: c.At, Op: detect.OpStrike, Path: fs.path, PID: target, Created: targetCT, Image: targetImage,
		Strike: &detect.Strike{Bait: fs.bait, ReadAt: fs.at, Place: place.ID, Kind: place.Kind, Name: place.Name, Host: host, By: by}}, nil)
}

// firstStrikeOf is the first strike pid (started at ct) is part of: its
// own, or that of a program up the chain that started it, up to
// strikeDepth, never past the terminal's shell or the coding agent.
func (e *Engine) firstStrikeOf(pid uint32, ct int64) (strikeKey, *firstStrike) {
	now := strikeNow()
	e.mu.Lock()
	e.pruneStrikes(now)
	fs := e.strikes[strikeKey{pid, ct}]
	n := len(e.strikes)
	e.mu.Unlock()
	if fs != nil {
		return strikeKey{pid, ct}, fs
	}
	if n == 0 {
		return strikeKey{}, nil
	}
	// (never tied to a warned program through a link only the start
	// reports name: reportSure)
	chain, _ := reportSure(e.ancestors(pid))
	for i, anc := range chain {
		if i >= strikeDepth || anc.CreateTime == 0 {
			break
		}
		k := strikeKey{anc.PID, anc.CreateTime}
		e.mu.Lock()
		fs := e.strikes[k]
		e.mu.Unlock()
		if fs != nil {
			return k, fs
		}
		e.mu.Lock()
		stop := false
		for _, s := range e.strikes {
			stop = stop || (s.session != 0 && s.session == anc.PID)
		}
		e.mu.Unlock()
		if stop {
			break // (a shell or agent: what else it runs isn't the warned command's)
		}
	}
	return strikeKey{}, nil
}

// strikeVerdict turns the verdict of a program told about mildly for
// opening a bait into a critical one: it then contacted an upload place.
func (e *Engine) strikeVerdict(v classify.Verdict, s *detect.Strike) classify.Verdict {
	e.mu.Lock()
	name := e.baitNames[s.Bait]
	e.mu.Unlock()
	if name == "" {
		name = s.Bait
	}
	after := time.Duration(0)
	if !s.ReadAt.IsZero() {
		after = time.Since(s.ReadAt).Round(time.Second)
	}
	mark := &classify.StrikeMark{Bait: s.Bait, BaitName: name, Place: s.Place, Kind: s.Kind, Name: s.Name, Host: s.Host, By: s.By, After: after}
	return classify.Verdict{Tier: config.TierCritical, Typed: v.Typed, Agent: v.Agent, Reader: v.Reader,
		Evasion: v.Privilege != "", Privilege: v.Privilege, Strike: mark,
		Reasons: append([]string{strikeWhy(mark)}, v.Reasons...)}
}

// strikeWhy says a second strike in ABA's own words (the app says it in
// the person's language, from the mark).
func strikeWhy(m *classify.StrikeMark) string {
	who := "a moment later"
	if m.After >= time.Minute {
		who = strconv.Itoa(int(m.After.Minutes())) + " min later"
	}
	if m.By != "" {
		who += " a program it started (" + m.By + ")"
	} else {
		who += " it"
	}
	if m.Kind == "direct" {
		return fmt.Sprintf("It opened the %s bait, and %s connected straight to an internet address (%s) on an unusual port, without looking up a name first. Some stealers send what they take that way, but so do some games and tools: if you don't know this program, press Not mine", m.BaitName, who, m.Host)
	}
	return fmt.Sprintf("It opened the %s bait, and %s contacted %s (%s). That is how stealers send out what they take. If it's a program of your own (a bot you're making), press It's mine", m.BaitName, who, m.Name, m.Host)
}

// raiseDirect tells about a warned program again, louder: it then
// connected straight to an address on an unusual port (see the top of
// this file). Never a freeze.
func (e *Engine) raiseDirect(key strikeKey, fs *firstStrike, c Contact, by string) {
	mark := &classify.StrikeMark{Bait: fs.bait, BaitName: fs.baitName, Kind: "direct", Host: c.Addr.String(), By: by,
		After: c.At.Sub(fs.at).Round(time.Second)}
	if mark.After < 0 {
		mark.After = 0
	}
	why := strikeWhy(mark)
	e.mu.Lock()
	a := fs.alert
	if a == nil || a.Verdict.Strike != nil || a.Tier == config.TierCritical {
		e.mu.Unlock()
		return
	}
	a.Verdict.Strike = mark
	a.Verdict.Reasons = append([]string{why}, a.Verdict.Reasons...)
	a.Summary = why
	if a.Status == alerts.StatusNoted {
		a.Status = "open"
	}
	cp := *a
	cp.Verdict.Reasons = append([]string(nil), a.Verdict.Reasons...)
	e.mu.Unlock()
	e.Ops.Logf("second strike: %s (pid %d) opened %s, then pid %d connected straight to %s: alert %s told about again", filepath.Base(fs.image), key.pid, fs.bait, c.PID, c.Addr, a.ID)
	if err := e.Ops.SaveAlert(&cp); err != nil {
		e.Ops.Logf("save alert: %v", err)
	}
	e.tell(&cp)
}

// usualPorts are the ports a connection straight to an address is
// ordinary on: the web's, mail's, file transfer and remote login's, DNS's,
// Git's and the push services' (Apple's, Google's). Anything else, over
// TCP, to a public address, without a name looked up, is unusual.
var usualPorts = map[uint16]bool{
	80: true, 443: true, 8080: true, 8443: true, // the web
	25: true, 110: true, 143: true, 465: true, 587: true, 993: true, 995: true, // mail
	20: true, 21: true, 22: true, 989: true, 990: true, 3389: true, // file transfer, remote login
	53: true, 853: true, // DNS
	9418: true,                         // Git
	5222: true, 5223: true, 5228: true, // push and chat (XMPP, Apple, Google)
}

func oddPort(p uint16) bool { return p != 0 && !usualPorts[p] }

// publicAddr reports whether a is an address on the internet (not this
// computer, a local network, a carrier's shared range or multicast).
func publicAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return false
	}
	if a.Is4() && netip.MustParsePrefix("100.64.0.0/10").Contains(a) {
		return false
	}
	return true
}

func joinReasons(v classify.Verdict) string {
	if len(v.Reasons) == 0 {
		return ""
	}
	return v.Reasons[0]
}
