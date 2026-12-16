package netrec

import (
	"fmt"
	"strings"
	"time"
)

// Who really started a process.
//
// A process's parent is whatever its starter said it was: on Windows any
// program may name another process it can open (Explorer, a terminal) as
// the parent of the one it starts, and Windows then lists that one as the
// parent everywhere. Malware does it to look started by you. Windows'
// start report, though, comes from the process that made the start: the
// record keeps that one too (proc.creator), and goes by it.
//
// Windows itself starts processes for whoever asked, naming that one the
// parent: the administrator prompt (the AppInfo service starts what you
// allowed, as the child of what asked for it), "Run as different user"
// (Secondary Logon), Windows Management Instrumentation. Where the maker
// is one of those services, in the Windows folder where only Windows puts
// them, the parent named is who asked, and it stands. Any other maker is
// the starter, and the parent it named is kept beside it (Claimed): a
// browser or an installer that does this for its own reasons is judged as
// itself, a program nobody vouches for is caught for the trick (see
// classify's faked parent rule).

// realStarter is the process that really made c, when that isn't the
// parent it was given (faked): nil when the record can't name it. faked
// is false where the maker is the parent, or a Windows service starting
// it for the parent (see above), or not known.
func (r *Record) realStarter(c *proc) (real *proc, claimed string, faked bool) {
	if c.creator == 0 || c.creator == c.ppid {
		return nil, "", false
	}
	cr := r.creatorOf(c)
	if cr != nil && ServiceStarter(cr.path) {
		return nil, "", false
	}
	claimed = fmt.Sprintf("PID %d", c.ppid)
	if p := r.parentOf(c); p != nil {
		claimed = p.forebear().Image
	}
	return cr, claimed, true
}

// creatorOf is the process that made c (c.creator), running when it
// started, if the record can tell for sure.
func (r *Record) creatorOf(c *proc) *proc {
	var found *proc
	for _, p := range r.procs[c.creator] {
		if p == c || p.start.IsZero() || p.start.After(c.start) {
			continue
		}
		if !p.exit.IsZero() && p.exit.Before(c.start) {
			continue
		}
		if p.exit.IsZero() && !r.heardThrough(p, c.start) {
			return nil
		}
		if found != nil {
			return nil
		}
		found = p
	}
	return found
}

// ServiceStarter reports whether image (a full path) is one of Windows'
// services that start processes for whoever asked, naming that one the
// parent (see above): only where Windows keeps them, its System32 (or
// SysWOW64, and wbem for WMI).
func ServiceStarter(image string) bool {
	p := strings.ToLower(image)
	if len(p) < 3 || p[1] != ':' || p[2] != '\\' {
		return false
	}
	dir, name := p[2:], ""
	if i := strings.LastIndex(dir, `\`); i >= 0 {
		dir, name = dir[:i], dir[i+1:]
	}
	switch dir {
	case `\windows\system32`, `\windows\syswow64`:
		switch name {
		case "svchost.exe", "services.exe", "wininit.exe", "winlogon.exe", "smss.exe", "csrss.exe", "lsass.exe", "consent.exe":
			return true
		}
	case `\windows\system32\wbem`, `\windows\syswow64\wbem`:
		return name == "wmiprvse.exe"
	}
	return false
}

// forebear is p as Lineage lists it.
func (p *proc) forebear() Forebear {
	img := p.path
	if img == "" {
		img = p.image
	}
	return Forebear{PID: p.pid, Image: img, Start: p.start, Exit: p.exit, CmdLine: p.cmdline, Unseen: p.unseen && p.path == "", Comm: p.comm}
}

// Origin is how the process pid that started at start came to be, as the
// record saw it: real is what really started it and claimed the parent it
// named instead, when those differ (faked; real's PID 0 when the record
// can't name the maker); confirmed is false where the record didn't hear
// it start, so its parent is only the one it named. ok is false when the
// record has no such process.
func (r *Record) Origin(pid uint32, start time.Time) (real Forebear, claimed string, faked, confirmed, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var cur *proc
	for _, p := range r.procs[pid] {
		if !p.start.IsZero() && near(p.start, start) {
			cur = p
		}
	}
	if cur == nil {
		return Forebear{}, "", false, false, false
	}
	// (The kernel's own starts decide where they answer; see
	// kernelConfirms.)
	confirmed = r.kernelConfirms(cur)
	rs, claimed, faked := r.realStarter(cur)
	if faked && rs != nil {
		real = rs.forebear()
	}
	return real, claimed, faked, confirmed, true
}
