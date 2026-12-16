package netrec

// Keeping the record of who started what across a restart of ABA's
// service (an update stops it too). Without it, the record that begins
// again knows only what runs and the parent each one names now: the
// script that started a tool and has ended since is gone, an orphan on
// macOS or Linux names launchd or init, and on Windows nothing that runs
// was seen starting (every parent "claimed, not seen", see origin.go).
//
// What is kept: the processes running when it was written, and what
// started them as the record saw it (those may have ended): for each, its
// PID, its parent's, when it started and ended, its program's path, the
// process that really made it (Windows), Windows' own numbers for it, and
// the command line the record kept (a script host's or a COM surrogate's
// only). Nothing the record doesn't hold in memory anyway.
//
// What is believed when the record begins again (RestoreAtBegin):
//   - only a file written in this same boot of the computer (the caller
//     compares Kept.Boot), whole and unchanged (its sum: one damaged or
//     edited by hand is set aside as a whole);
//   - a process kept as running only where a process with that PID and
//     that start runs now: a PID used again since is someone else, and
//     inherits nothing;
//   - one that ended while the service was stopped is kept as ended when
//     the file was written, so nothing started after then is ever put
//     down to it.
// What started while the service was stopped was seen by no one: its
// parent stays "claimed, not seen".

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// keptVersion is the file's format; maxKept is the most processes kept.
const (
	keptVersion = 1
	maxKept     = 8192
)

// Kept is the record of who started what, as it is written down.
type Kept struct {
	Version int `json:"version"`
	// Boot names this boot of the computer (the caller's): a file from
	// another is never believed.
	Boot string `json:"boot"`
	// Saved is when it was written, on the record's clock.
	Saved time.Time `json:"saved"`
	// Creators: the record was told who made each process (Windows).
	Creators bool       `json:"creators,omitempty"`
	Procs    []KeptProc `json:"procs"`
}

// KeptProc is one process in Kept.
type KeptProc struct {
	PID       uint32    `json:"pid"`
	PPID      uint32    `json:"ppid"`
	Start     time.Time `json:"start"`
	Exit      time.Time `json:"exit,omitzero"` // zero: running when it was written
	Image     string    `json:"image,omitempty"`
	Path      string    `json:"path,omitempty"`
	Forked    bool      `json:"forked,omitempty"`
	Seq       uint64    `json:"seq,omitempty"`
	ParentSeq uint64    `json:"parentSeq,omitempty"`
	Creator   uint32    `json:"creator,omitempty"`
	// Made: the kernel's own starts said Creator made it (Windows; see
	// KernelStarts). Kept in the service's own data folder, which only
	// administrators can write.
	Made    bool   `json:"made,omitempty"`
	CmdLine string `json:"cmdline,omitempty"`
	// AtName: the file it runs was seen at its name, in ABA's own view
	// (Linux: the start record's look, or NoteAtName's for one running
	// before), so a routine update that replaces it while it runs still
	// leaves it its package's name after the service restarts (only for
	// procinfo's deleted-name rule; see procinfo.RestoreAtName).
	AtName *KeptAtName `json:"atName,omitempty"`
}

// KeptAtName is the file a process was seen running at its name: the name
// and the file's numbers.
type KeptAtName struct {
	Image string `json:"image"`
	Dev   uint64 `json:"dev"`
	Ino   uint64 `json:"ino"`
}

// keptAtName is what the record (or procinfo's note) saw of the running
// process p at its name, if anything.
func keptAtName(p *proc) *KeptAtName {
	if !p.exit.IsZero() {
		return nil
	}
	if e := p.started; e != nil && e.AtName && e.Ino != 0 && e.Image != "" {
		return &KeptAtName{e.Image, e.Dev, e.Ino}
	}
	if img, dev, ino, ok := procinfo.NotedAtNameOf(p.pid); ok {
		return &KeptAtName{img, dev, ino}
	}
	return nil
}

// Keep is what the record would write down now: the processes running
// (that it saw start, or found running), and what started each, as far
// as its chain goes. At most maxKept; the longest-running dropped first
// past that (the newest are the ones a catch is most likely to need). ok
// is false while what was kept before still waits to be taken back (the
// record hasn't begun yet: writing now would lose it), or nothing runs.
func (r *Record) Keep(boot string) (k Kept, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.restore != nil {
		return Kept{}, false
	}
	k = Kept{Version: keptVersion, Boot: boot, Saved: r.now(), Creators: r.creators}
	var live []*proc
	for _, list := range r.procs {
		for _, p := range list {
			// (Never PID 0: macOS lists its kernel, kernel_task, as one,
			// and a file with it was set aside as damaged at every start,
			// losing who started what across each restart: Mac test
			// 2026-12-14.)
			if p.exit.IsZero() && !p.start.IsZero() && p.pid != 0 {
				live = append(live, p)
			}
		}
	}
	sort.Slice(live, func(i, j int) bool { return live[i].start.After(live[j].start) })
	in := map[*proc]bool{}
	var out []*proc
	put := func(p *proc) bool {
		if in[p] {
			return true
		}
		if len(out) >= maxKept {
			return false
		}
		in[p] = true
		out = append(out, p)
		return true
	}
	for _, p := range live {
		if !put(p) {
			break
		}
		// What started it, as the record's chain goes (Lineage's steps).
		cur := p
		for range 16 {
			if cur.ppid == 0 || cur.ppid == cur.pid {
				break
			}
			next, _, faked := r.realStarter(cur)
			if !faked {
				next = r.parentOf(cur)
			}
			if next == nil || next.pid == 0 || !put(next) {
				break
			}
			cur = next
		}
	}
	for _, p := range out {
		k.Procs = append(k.Procs, KeptProc{PID: p.pid, PPID: p.ppid, Start: p.start, Exit: p.exit, Image: p.image, Path: p.path,
			Forked: p.forked, Seq: p.seq, ParentSeq: p.parentSeq, Creator: p.creator, CmdLine: p.cmdline,
			Made: p.creator != 0 && r.kernel.MadeBy(p.pid, p.start, p.creator), AtName: keptAtName(p)})
	}
	return k, len(k.Procs) > 0
}

// keptFile is the file's form: the record, and its sum, so a file damaged
// or edited by hand is seen as such.
type keptFile struct {
	Sum  string          `json:"sum"`
	Body json.RawMessage `json:"body"`
}

// EncodeKept is k as it is written to its file.
func EncodeKept(k Kept) ([]byte, error) {
	body, err := json.Marshal(k)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	return json.Marshal(keptFile{Sum: hex.EncodeToString(sum[:]), Body: body})
}

// DecodeKept reads a file EncodeKept wrote, for the boot boot. Any doubt
// (damaged, edited, another format, another boot, too big, a process
// without a start) sets the whole file aside.
func DecodeKept(b []byte, boot string) (Kept, error) {
	var f keptFile
	if err := json.Unmarshal(b, &f); err != nil {
		return Kept{}, errors.New("it is damaged")
	}
	sum := sha256.Sum256(f.Body)
	if f.Sum == "" || f.Sum != hex.EncodeToString(sum[:]) {
		return Kept{}, errors.New("it was changed after ABA wrote it")
	}
	var k Kept
	d := json.NewDecoder(bytes.NewReader(f.Body))
	d.DisallowUnknownFields()
	if err := d.Decode(&k); err != nil {
		return Kept{}, errors.New("it is damaged")
	}
	switch {
	case k.Version != keptVersion:
		return Kept{}, errors.New("another version of ABA wrote it")
	case boot == "" || k.Boot != boot:
		return Kept{}, errors.New("it is from before the computer last started")
	case len(k.Procs) > maxKept:
		return Kept{}, errors.New("it is too big")
	}
	for _, p := range k.Procs {
		if p.PID == 0 || p.Start.IsZero() || !p.Exit.IsZero() && p.Exit.Before(p.Start) || p.Start.After(k.Saved.Add(sameStart)) ||
			p.AtName != nil && (!p.Exit.IsZero() || p.AtName.Ino == 0 || !strings.HasPrefix(p.AtName.Image, "/")) {
			return Kept{}, errors.New("it is damaged")
		}
	}
	return k, nil
}

// RestoreAtBegin has the record take k back the next time it begins
// (Began), once what runs then is on it: see the top of this file.
func (r *Record) RestoreAtBegin(k Kept) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.restore = &k
}

// restoreLocked takes k back (r.mu held).
func (r *Record) restoreLocked(k Kept) {
	if k.Creators {
		r.creators = true
	}
	// The time the service was down is a gap in the kernel's starts (an
	// end not seen then could hand a number used again to the process that
	// had it before): from when this was saved until the kernel's events
	// are read again.
	if r.kernel == nil {
		r.kernel = newKernelStarts()
	}
	r.kernel.Lost(k.Saved.Add(-2*time.Second), r.began)
	r.kernel.downSince(k.Saved)
	for _, kp := range k.Procs {
		if kp.Made && kp.Creator != 0 {
			// (what the kernel said before the restart: still its word)
			if r.kernel == nil {
				r.kernel = newKernelStarts()
			}
			r.kernel.Started(kp.PID, kp.Creator, kp.Start)
		}
		var cur *proc
		for _, p := range r.procs[kp.PID] {
			if !p.start.IsZero() && near(p.start, kp.Start) {
				cur = p
			}
		}
		if cur != nil {
			if kp.Exit.IsZero() && cur.exit.IsZero() {
				cur.merge(kp) // the same process, running still
				if a := kp.AtName; a != nil {
					procinfo.RestoreAtName(kp.PID, a.Image, a.Dev, a.Ino)
				}
			}
			continue
		}
		exit := kp.Exit
		if exit.IsZero() {
			// Running when the file was written, gone now: it ended some
			// time since. Nothing that started after then is its.
			exit = k.Saved
		}
		p := &proc{pid: kp.PID, ppid: kp.PPID, start: kp.Start, exit: exit, image: kp.Image, path: kp.Path, forked: kp.Forked,
			seq: kp.Seq, parentSeq: kp.ParentSeq, creator: kp.Creator, cmdline: kp.CmdLine, seen: exit, first: kp.Start, last: exit}
		if p.image == "" {
			p.image = baseName(p.path)
		}
		r.add(p)
	}
}

// merge takes back what the record had seen of p, a process running still
// that the record found running again when it began.
func (p *proc) merge(kp KeptProc) {
	// Its start as the system reported it then (Linux: to the nanosecond),
	// not as a look finds it now (/proc: clock ticks, rounded down): a fork
	// made within a tick of it (tmux's server) would otherwise have
	// "started" after its child, and be no parent of it (parentOf).
	p.start = kp.Start
	if kp.PPID != 0 {
		p.ppid = kp.PPID // (macOS, Linux: the parent it had before it was handed to launchd or init)
	}
	if p.creator == 0 {
		p.creator = kp.Creator
	}
	if p.seq == 0 {
		p.seq, p.parentSeq = kp.Seq, kp.ParentSeq
	}
	if p.path == "" {
		p.path = kp.Path
	}
	if p.image == "" {
		p.image = kp.Image
	}
	if p.cmdline == "" {
		p.cmdline = kp.CmdLine
	}
}
