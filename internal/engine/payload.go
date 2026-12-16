package engine

// What a caught program ran and loaded, looked at once the alert is out:
// the file a host program (rundll32…) was told to run, the add-ons (DLLs)
// it had loaded, who signed the programs that started it. Everything here
// names files the caught program chose (its command line, what it mapped,
// the folder it ran in), so it's looked at with package safefile (no
// links, no other computers, no waiting on its oplocks, baits recognised by
// the file itself) and every step is bounded in time: a call that hangs is
// abandoned, never waited for. Nothing here runs before the alert is
// saved, shown and the program held.

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/caught"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/hosted"
	"github.com/vulnix0x4/a-better-antivirus/internal/origin"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
)

const (
	// maxPayload: a bigger file isn't fingerprinted (DLLs and scripts are
	// far smaller; a padded one says so).
	maxPayload = 64 << 20
	// maxProgram: the caught program's own file is fingerprinted up to this
	// size (once the alert is out); cheapProgram for a warning or a note.
	maxProgram   = 512 << 20
	cheapProgram = 64 << 20
	detailsWait  = 10 * time.Second // all of it
	stepWait     = 3 * time.Second  // one file
	maxChecks    = 64               // files looked at for the add-on list
)

// toHosted is t as an alert keeps it.
func toHosted(t *hosted.Target) *alerts.Hosted {
	return &alerts.Hosted{Kind: t.Kind, Path: t.Path, Entry: t.Entry, Via: t.Via, Code: t.Code, CLSID: t.CLSID,
		Remote: t.Remote, Missing: t.Missing, Unchecked: t.Unchecked, Skip: t.Skip, LinkedBefore: t.LinkedBefore}
}

// withinValue is safefile.Bounded (a cap on calls given up on included).
func withinValue[T any](d time.Duration, fn func() T) (T, bool) { return safefile.Bounded(d, fn) }

// originWait: how long the popup may wait for the program's download mark.
const originWait = 200 * time.Millisecond

// quickOrigin puts the program's download mark ("Downloaded from …") on a
// before it's shown, if it can be read the safe way within originWait
// (only the mark: the file itself isn't read). Windows only; elsewhere,
// and when it takes longer, the app and the report show it once
// afterAlert has it.
func (e *Engine) quickOrigin(a *alerts.Alert, image string) {
	if runtime.GOOS != "windows" || image == "" {
		return
	}
	e.mu.Lock()
	has := a.Process == nil || a.Process.Origin != nil
	e.mu.Unlock()
	if has {
		return
	}
	baits := e.baitIDs()
	o, ok := withinValue(originWait, func() *origin.Origin {
		f := e.Ops.Examine(image, safefile.Options{ZoneOnly: true, Bait: func(id string) string { return baits[id] }})
		if f.Bait != "" {
			return nil
		}
		return origin.FromZone(image, f.Zone)
	})
	if !ok || o == nil {
		return
	}
	e.mu.Lock()
	np := *a.Process // (a new copy: see afterAlert)
	np.Origin = o
	a.Process = &np
	e.mu.Unlock()
}

// downloaded reports whether image carries a download mark, read the safe
// way within originWait (the classifier's Downloaded). Windows only. Not
// read in time: false, as if it had none.
func (e *Engine) downloaded(image string) bool {
	if runtime.GOOS != "windows" || image == "" {
		return false
	}
	baits := e.baitIDs()
	o, ok := withinValue(originWait, func() *origin.Origin {
		f := e.Ops.Examine(image, safefile.Options{ZoneOnly: true, Bait: func(id string) string { return baits[id] }})
		if f.Bait != "" {
			return nil
		}
		return origin.FromZone(image, f.Zone)
	})
	return ok && o != nil
}

// found is what afterAlert found, to put on the alert.
type found struct {
	fileCommit string
	hosts      []string // positive evidence for a backup already connected before the freeze
	hosted     *alerts.Hosted
	parents    []procinfo.Parent
	modules    []alerts.Module
	more       int
	listed     bool            // modules were looked for
	origin     *origin.Origin  // the download mark of the script it ran
	arrival    *origin.Arrival // how it got here
	// incomplete: the list of what it had loaded couldn't be finished
	// (see procinfo.Modules).
	incomplete bool
	sha256     string // the program's own fingerprint
	// signature: the program's signature, checked again after the alert
	// with more time, when it couldn't be before (nil: not, or still not).
	signature *provenance.Result
}

// afterAlert looks at what a's program ran and (while it's frozen) had
// loaded, and puts it on a. Reports whether it added anything. At most
// detailsWait; not full: the program's own file only up to cheapProgram,
// in one step's time.
func (e *Engine) afterAlert(a *alerts.Alert, c caught.Case, full bool) bool {
	e.mu.Lock()
	cls := e.classifier
	if a.Process == nil || cls == nil {
		e.mu.Unlock()
		return false
	}
	p := *a.Process
	flatpak := a.Verdict.Flatpak
	p.Parents = append([]procinfo.Parent(nil), p.Parents...)
	if p.Hosted != nil {
		h := *p.Hosted
		p.Hosted = &h
	}
	e.mu.Unlock()

	frozen := hasPID(c.Frozen, c.PID)
	deadline := time.Now().Add(e.detailsWait)
	res := make(chan found, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				e.Ops.Logf("PANIC looking at what %s ran: %v", a.ID, r)
				res <- found{}
			}
		}()
		out := e.look(cls, &p, c, frozen, full, deadline)
		// Network queries can wait for the recorder. Never hold the initial
		// alert or crowd out file evidence to collect this optional detail.
		if full && frozen && c.PID == p.PID && time.Until(deadline) > 5*time.Second {
			out.hosts = e.frozenBackupHosts(&p)
		}
		if full && flatpak != nil && flatpak.By == "" && time.Until(deadline) > 3*time.Second {
			file, sum := p.Image, out.sha256
			if flatpak.Via != "" {
				file, sum = "", ""
				if h := out.hosted; h != nil && h.By == "" && h.Kind == hosted.KindScript && !h.Unchecked && h.Bait == "" {
					file, sum = h.Path, h.SHA256
				}
			}
			if sum != "" {
				out.fileCommit, _ = withinValue(2500*time.Millisecond, func() string { return provenance.FlatpakCommit(flatpak.ID, file, sum) })
			}
		}
		res <- out
	}()
	var f found
	select {
	case f = <-res:
	case <-time.After(e.detailsWait + time.Second):
		e.Ops.Logf("alert %s: looking at what it ran and loaded took too long; left out", a.ID)
		return false
	}
	if f.hosted == nil && f.parents == nil && !f.listed && f.origin == nil && f.sha256 == "" && f.signature == nil && f.arrival == nil && len(f.hosts) == 0 {
		return false
	}
	// A new copy of the program's details, not a change to the one others
	// may have copied the alert with (see collectDetails).
	e.mu.Lock()
	np := *a.Process
	if len(f.hosts) > 0 && !np.SentKnown && np.PID == p.PID && np.CreateTime == p.CreateTime && np.Image == p.Image {
		np.SentTo, np.SentKnown = f.hosts, true
	}
	if f.hosted != nil && (a.Kind != alerts.KindDNSBlock || np.Hosted == nil || np.Hosted.SHA256 == "" ||
		paths.Same(f.hosted.Path, np.Hosted.Path) && strings.EqualFold(f.hosted.SHA256, np.Hosted.SHA256)) {
		np.Hosted = f.hosted
	}
	if f.parents != nil {
		np.Parents = f.parents
	}
	if f.listed {
		np.Modules, np.ModulesMore, np.ModulesIncomplete = f.modules, f.more, f.incomplete
	}
	if f.origin != nil {
		np.Origin = f.origin
	}
	if f.arrival != nil {
		np.Arrival = f.arrival
	}
	if f.sha256 != "" {
		np.SHA256 = f.sha256
	}
	if f.fileCommit != "" && flatpak != nil && a.Verdict.Flatpak == flatpak && np.PID == p.PID && np.CreateTime == p.CreateTime && np.Image == p.Image {
		mark := *flatpak
		if flatpak.Via == "" {
			mark.FileCommit, mark.FileSHA256 = f.fileCommit, f.sha256
		} else if f.hosted != nil && np.Hosted == f.hosted {
			mark.FileCommit, mark.FileSHA256 = f.fileCommit, f.hosted.SHA256
		}
		a.Verdict.Flatpak = &mark
	}
	if np.Signature.Unchecked == provenance.UncheckedBig {
		np.TooBig = true // (kept whatever the check below finds: see trust.ForGood)
	}
	if f.signature != nil && np.Signature.Unknown && !np.Signature.IsReplaced() {
		// (The verdict stays: it was judged on what could be known then.
		// This is for you, and for trusting a signed program by its
		// publisher.)
		np.Signature = *f.signature
	}
	a.Process = &np
	e.mu.Unlock()
	return true
}

// look does afterAlert's looking, on p (a copy).
func (e *Engine) look(cls *classify.Classifier, p *alerts.Process, c caught.Case, frozen, full bool, deadline time.Time) found {
	var f found
	baits := e.baitIDs()
	bait := func(id string) string { return baits[id] }
	examineWith := func(path string, o safefile.Options, step time.Duration) (safefile.Facts, bool) {
		d := step
		if left := time.Until(deadline); left < d {
			d = left
		}
		if d <= 0 {
			return safefile.Facts{}, false
		}
		o.Deadline, o.Bait = time.Now().Add(d), bait
		return withinValue(d, func() safefile.Facts { return e.Ops.Examine(path, o) })
	}
	examineUpTo := func(path string, max int64, step time.Duration) (safefile.Facts, bool) {
		return examineWith(path, safefile.Options{MaxHash: max}, step)
	}
	examine := func(path string) (safefile.Facts, bool) { return examineUpTo(path, maxPayload, e.stepWait) }

	// The program's own file: its fingerprint and download mark (its
	// signature was checked before the alert). A bigger file than a
	// payload is fingerprinted, with a little more time, leaving the rest
	// for what it ran and loaded.
	var marks []*origin.Origin // download marks, in the order they count
	progFile := p.Image
	if v := classify.LiveView(p.PID, p.Image); v != "" {
		progFile = v // (a toolbox program that has exited: the same file, through its shell)
	}
	if p.Image != "" {
		max, step := int64(maxProgram), e.stepWait+e.stepWait/3
		if !full {
			max, step = cheapProgram, e.stepWait
		}
		if facts, ok := examineWith(progFile, safefile.Options{MaxHash: max, NoSignature: true}, step); ok {
			f.sha256 = facts.SHA256
			marks = append(marks, origin.FromZone(p.Image, facts.Zone))
		}
	}

	// What it ran.
	if h := p.Hosted; h != nil && runtime.GOOS != "windows" {
		f.hosted = e.hostedByName(h)
	} else if h != nil && !h.Remote && h.Kind != hosted.KindURL && h.Kind != hosted.KindCode {
		nh := h
		img, cl := p.Image, p.CommandLine
		if h.By != "" {
			img, cl = h.By, h.ByCmd // (a tool the script ran: its launcher ran it)
		}
		if t, ok := withinValue(e.stepWait, func() *hosted.Target { return e.Ops.Resolve(img, cl, h.Cwd, h.UserSID) }); ok && t != nil {
			nh = toHosted(t)
			nh.Cwd, nh.UserSID = h.Cwd, h.UserSID
			nh.By, nh.ByPID, nh.ByStart, nh.ByCmd = h.By, h.ByPID, h.ByStart, h.ByCmd
		} else {
			hc := *h
			nh = &hc
			if !hosted.Absolute(nh.Path) {
				// A bare name ("helper.dll") that couldn't be looked for in
				// time: it isn't a place, so nothing more can be said.
				nh.Skip = safefile.SkipSlow
			}
		}
		nh.Unchecked = false
		if nh.Path != "" && !nh.Remote && nh.Skip == "" && (!nh.Missing || hosted.Absolute(nh.Path)) {
			// (A file the search didn't find is looked at once more: "not
			// there" and "reached through a link" are different answers.)
			nh.Missing = false
			facts, ok := examine(nh.Path)
			switch {
			case !ok:
				nh.Skip = safefile.SkipSlow
			case facts.Bait != "":
				nh.Bait = facts.Bait
			case facts.Missing:
				nh.Missing = true
			case facts.Skip != "" && facts.SHA256 == "" && facts.Signature == nil:
				nh.Skip = facts.Skip
				nh.Remote = facts.Skip == safefile.SkipRemote
			default:
				nh.SHA256, nh.Signature = facts.SHA256, facts.Signature
				// Its download mark, read through the very handle the look
				// opened (never by name).
				nh.Origin = origin.FromZone(nh.Path, facts.Zone)
				nh.Skip = facts.Skip
			}
		}
		f.hosted = nh
	}

	if f.hosted != nil && f.hosted.Origin != nil {
		f.origin = f.hosted.Origin // (where the script it ran came from: the program is the system's)
	}
	// The download mark of the script a runtime ran (python.exe x.py),
	// named by its command line: looked at like the payload.
	if s := droppedScript(p); s != "" {
		if f.hosted != nil && paths.Same(f.hosted.Path, s) {
			f.origin = f.hosted.Origin
		} else if facts, ok := examine(s); ok && facts.Bait == "" {
			f.origin = origin.FromZone(s, facts.Zone) // (read through the look's own handle)
		}
	}

	// Who signed what started it.
	var parents []procinfo.Parent
	for i, par := range p.Parents {
		if i == 0 {
			parents = append([]procinfo.Parent(nil), p.Parents...)
		}
		if par.Exited || par.Image == "" {
			continue
		}
		if facts, ok := examine(par.Image); ok {
			if facts.Signature != nil && facts.Signature.Valid {
				parents[i].Signer = facts.Signature.Signer
			}
			parents[i].SHA256 = facts.SHA256
			marks = append(marks, origin.FromZone(par.Image, facts.Zone))
		}
	}
	f.parents = parents
	// Where it came from: the script it ran (above), else the program, else
	// what started it (a downloaded installer that unpacked it into Temp).
	if f.origin == nil {
		for _, o := range marks {
			if o != nil {
				f.origin = o
				break
			}
		}
	}
	if runtime.GOOS != "windows" {
		todo := map[int]string{}
		for i, par := range parents {
			if !par.Exited && par.Image != "" && par.SHA256 == "" {
				todo[i] = par.Image
			}
		}
		if len(todo) > 0 {
			if got, ok := withinValue(e.stepWait, func() map[int]string {
				sums := map[int]string{}
				for i, img := range todo {
					if fi, err := os.Stat(img); err != nil || !fi.Mode().IsRegular() || fi.Size() > maxPayload {
						continue
					}
					if sum, err := procinfo.FileSHA256(img); err == nil {
						sums[i] = sum
					}
				}
				return sums
			}); ok {
				for i, sum := range got {
					parents[i].SHA256 = sum
				}
			}
		}
	}
	if runtime.GOOS != "windows" && (f.sha256 == "" || f.origin == nil) {
		// Elsewhere there's no safefile yet: read by name, but after the
		// alert and bounded all the same.
		type byName struct {
			sha256 string
			origin *origin.Origin
		}
		needSHA, needOrigin := f.sha256 == "" && p.Image != "", f.origin == nil
		if got, ok := withinValue(e.stepWait, func() byName {
			var b byName
			if needSHA {
				b.sha256, _ = procinfo.FileSHA256(progFile)
			}
			if needOrigin {
				b.origin = origin.Find(originCandidates(p)...)
			}
			return b
		}); ok {
			if needSHA {
				f.sha256 = got.sha256
			}
			if needOrigin {
				f.origin = got.origin
			}
		}
	}

	// How it got here (the script it ran, else the program).
	script, scriptSigned := "", false
	if f.hosted.File() {
		script, scriptSigned = f.hosted.Path, f.hosted.Signature != nil && f.hosted.Signature.Valid
	} else if s := droppedScript(p); s != "" {
		script = s
	}
	f.arrival = e.arrival(cls, p, script, scriptSigned, deadline, examineWith)

	// What it had loaded: only while it's frozen (nothing can load or
	// unload meanwhile).
	// (Windows only: elsewhere nothing lists them yet, and an empty list
	// isn't an unfinished one.)
	if frozen && runtime.GOOS == "windows" {
		type listing struct {
			files    []string
			complete bool
		}
		got, ok := withinValue(e.stepWait, func() listing {
			files, complete := e.Ops.Modules(c.PID)
			return listing{files, complete}
		})
		files, complete := got.files, got.complete && ok
		if ok {
			skip, own := "", ""
			if f.hosted != nil {
				skip = f.hosted.Path
			}
			if p.Signature.Valid {
				own = p.Signature.Signer
			}
			f.modules, f.more = e.modules(cls, files, c.Image, skip, own, examine)
		}
		f.listed, f.incomplete = true, !complete
	}

	// A signature that couldn't be checked before the alert (too big, too
	// slow), checked with what time is left: a signed program is then
	// shown as signed, and can be trusted by its publisher.
	// (Not for a program whose file at its name isn't the one it runs: that
	// file's signature says nothing about it.)
	if full && p.Image != "" && p.Signature.Unknown && !p.Signature.IsReplaced() {
		if facts, ok := examineWith(p.Image, safefile.Options{NoHash: true}, time.Until(deadline)); ok && facts.Signature != nil && !facts.Signature.Unknown {
			f.signature = facts.Signature
		}
	}
	return f
}

// modules are the add-ons in files (what's mapped into the program) that
// aren't the system's own: outside Windows' own folders and not signed by
// Microsoft (or by own, the program's own maker: Chrome's own DLLs say
// nothing). Unsigned ones first, at most alerts.MaxModules; more counts the
// ones left out (or not looked at once the time ran out). The program's
// own file and skip (the payload, listed on its own) aren't in it.
func (e *Engine) modules(cls *classify.Classifier, files []string, image, skip, own string,
	examine func(string) (safefile.Facts, bool)) (list []alerts.Module, more int) {
	var unsigned, signed []alerts.Module
	checked := 0
	for _, f := range files {
		if f == "" || paths.Same(f, image) || (skip != "" && paths.Same(f, skip)) || cls.SystemModule(f) {
			continue
		}
		if checked >= maxChecks {
			more++
			continue
		}
		checked++
		facts, ok := examine(f)
		m := alerts.Module{Path: f, SHA256: facts.SHA256}
		switch {
		case !ok:
			m.Skip = safefile.SkipSlow
		case facts.Bait != "":
			m.Skip = "that's one of ABA's baits"
		case facts.Signature != nil:
			m.Signature = *facts.Signature
			if classify.OSVendorSigned(m.Signature) || (own != "" && m.Signature.Valid && m.Signature.Signer == own) {
				continue
			}
		case facts.Skip != "":
			m.Skip = facts.Skip
		case facts.Missing:
			m.Skip = "it isn't there now"
		}
		if m.Signature.Valid {
			signed = append(signed, m)
		} else {
			unsigned = append(unsigned, m)
		}
	}
	list = append(unsigned, signed...)
	if len(list) > alerts.MaxModules {
		more += len(list) - alerts.MaxModules
		list = list[:alerts.MaxModules]
	}
	return list, more
}

// baitIDs are the baits' file IDs (bait ID by file ID): a file is one of
// them whatever name it's reached by (a hard link, an old folder name).
// A bait path that has a link in it gets no ID here (it isn't followed).
func (e *Engine) baitIDs() map[string]string {
	e.mu.Lock()
	byPath := make(map[string]string, len(e.index))
	for k, id := range e.index {
		byPath[k] = id
	}
	e.mu.Unlock()
	out := map[string]string{}
	for p, id := range byPath {
		if fid, ok := e.Ops.FileID(p); ok { // (safefile.BaitID: no link in the bait's place)
			out[fid] = id
		}
	}
	return out
}

// saveCopy saves a as it is now (copied under the lock: see collectDetails).
func (e *Engine) saveCopy(a *alerts.Alert, what string) {
	e.mu.Lock()
	cp := *a
	cp.Baits = append([]alerts.BaitHit(nil), a.Baits...)
	seq := e.saves.stamp(a)
	e.mu.Unlock()
	if err := e.saves.save(e.Ops, &cp, seq); err != nil {
		e.Ops.Logf("save alert %s %s: %v", a.ID, what, err)
	}
}

// hostedByName looks at the script a launcher ran on macOS and Linux
// (classify.HostedScript): there's no safefile there yet, so by name, after
// the alert and bounded like the rest. A bait is never read.
func (e *Engine) hostedByName(h *alerts.Hosted) *alerts.Hosted {
	nh := *h
	nh.Unchecked = false
	if nh.Kind != hosted.KindScript || !filepath.IsAbs(nh.Path) {
		return &nh
	}
	e.mu.Lock()
	id := e.index[paths.Key(nh.Path)]
	baitKeys := make(map[string]string, len(e.index))
	for k, v := range e.index {
		baitKeys[k] = v
	}
	e.mu.Unlock()
	if id != "" {
		nh.Bait = id
		return &nh
	}
	type res struct {
		missing   bool
		skip, sum string
		sig       provenance.Result
		origin    *origin.Origin
		realBait  string
	}
	r, ok := withinValue(e.stepWait, func() res {
		// A bait reached by another name (a link to it): the same file.
		if fi, err := os.Stat(nh.Path); err == nil {
			for key, id := range baitKeys {
				if strings.EqualFold(filepath.Base(key), fi.Name()) || strings.EqualFold(filepath.Base(key), filepath.Base(resolved(nh.Path))) {
					if bi, err := os.Stat(key); err == nil && os.SameFile(fi, bi) {
						return res{realBait: id}
					}
				}
			}
		}
		fi, err := os.Stat(nh.Path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return res{missing: true}
		case err != nil:
			return res{skip: safefile.SkipFailed}
		case !fi.Mode().IsRegular():
			return res{skip: safefile.SkipNotFile}
		case fi.Size() > maxPayload:
			return res{skip: safefile.SkipBig}
		}
		sum, err := procinfo.FileSHA256(nh.Path)
		if err != nil {
			return res{skip: safefile.SkipFailed}
		}
		return res{sum: sum, sig: provenance.Verify(nh.Path), origin: origin.Find(nh.Path)}
	})
	switch {
	case !ok:
		nh.Skip = safefile.SkipSlow
	case r.realBait != "":
		nh.Bait = r.realBait
	case r.missing:
		nh.Missing = true
	case r.skip != "":
		nh.Skip = r.skip
	default:
		sig := r.sig
		nh.SHA256, nh.Signature, nh.Origin = r.sum, &sig, r.origin
	}
	return &nh
}

// resolved is p with its links followed (p itself when that fails).
func resolved(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return p
}
