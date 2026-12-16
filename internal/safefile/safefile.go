// Package safefile looks at a file a caught program named (the DLL it ran,
// a module it loaded) without letting that program steer ABA's service:
//
//   - only a plain path on a local drive: never another computer (a UNC or
//     WebDAV path would make Windows sign in there as this computer), a
//     device or a pipe;
//   - never through a link: a junction or symbolic link anywhere in the
//     path stops the look (one could lead to another computer, a pipe or a
//     bait under another name);
//   - never waiting on another program: a file someone holds an oplock on
//     (a frozen stealer would never let go) is left alone;
//   - one handle, opened once: what is fingerprinted and checked for a
//     signature is the file that was opened, whatever happens to the name;
//   - ABA's own baits are recognised by the file itself (its ID), not its
//     name, before anything is read: a hard link or another path to a bait
//     is still a bait.
//
// The callers also bound the time a look may take (it runs after the alert
// is out, never before).
package safefile

import (
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Facts is what a look found.
type Facts struct {
	ID   string // the file's identity (paths.FileID's form), "" if not opened
	Size int64
	// Changed and USN: see Stamp (what was looked at, when it was opened).
	Changed, USN int64
	// Bait is the ID of the bait it is ("" none): then nothing was read.
	Bait      string
	SHA256    string             // "" when not read (too big, too slow, or Skip)
	Signature *provenance.Result // nil when not checked
	// Skip says in words why ABA didn't look at it ("" when it did).
	Skip string
	// Missing: there's no such file.
	Missing bool
	// Zone is its download mark (the Zone.Identifier stream), read through
	// the same handle (nil: none, or not read).
	Zone []byte
	// Created is when the file was made on this computer (its creation
	// time; zero: not read).
	Created time.Time
}

// Stamp is what was looked at.
func (f Facts) Stamp() Stamp { return Stamp{ID: f.ID, Size: f.Size, Changed: f.Changed, USN: f.USN} }

// Stamp tells one state of a file from another, for keeping what's found
// about it (its signature, its fingerprint) without reading it again.
type Stamp struct {
	ID            string // the file's identity
	Size, Changed int64  // its size; when it last changed in any way
	// USN is the file's update sequence number: the drive's change journal
	// moves it on every change to the file, and no program can set it
	// (unlike the change time: SetFileInformationByHandle can put that
	// back). 0: the drive keeps no journal.
	USN int64
}

// Ident is s as a key for looks under way at once ("" for no file).
func (s Stamp) Ident() string {
	if s.ID == "" {
		return ""
	}
	return s.ID + "|" + strconv.FormatInt(s.Size, 10) + "|" + strconv.FormatInt(s.Changed, 10) + "|" + strconv.FormatInt(s.USN, 10)
}

// Key is s as a key for keeping what's found about the file: "" when that
// can't be trusted (no change journal: a file rewritten in place with its
// times put back would look the same).
func (s Stamp) Key() string {
	if s.USN == 0 {
		return ""
	}
	return s.Ident()
}

// Options bound a look.
type Options struct {
	MaxHash  int64     // bigger files aren't fingerprinted or checked
	Deadline time.Time // stop reading then (zero: no deadline)
	// Bait names the bait a file ID is ("" none). May be nil.
	Bait func(id string) string
	// NoHash: only the signature (and the download mark); NoSignature: only
	// the fingerprint; ZoneOnly: only the download mark (nothing of the
	// file itself is read).
	NoHash, NoSignature, ZoneOnly bool
}

// Words for Facts.Skip.
const (
	SkipLink    = "it's reached through a link, so ABA didn't follow it"
	SkipHeld    = "another program is holding it, so ABA didn't wait for it"
	SkipBig     = "too big to fingerprint"
	SkipSlow    = "reading it took too long"
	SkipRemote  = "on another computer (or not a plain file): ABA didn't look at it"
	SkipNoDrive = "not on a drive letter, so ABA didn't look at it"
	SkipStream  = "a hidden part (a stream) of another file, so ABA didn't look at it"
	SkipCloud   = "stored in the cloud, not downloaded, so ABA didn't read it"
	SkipOldWin  = "ABA can't look at it safely on this version of Windows"
	SkipNotFile = "not a plain file"
	SkipFailed  = "ABA couldn't open it"
	SkipGone    = "it isn't there"
	SkipBusy    = "ABA had too many other files to look at just then"
	SkipCrashed = "ABA's own look at it failed"
)

// Unchecked is the signature result for a file whose look was skipped
// for skip's reason. What a program can cause itself (holding the file, a
// link, a stream, another computer, a file it deleted or made unreadable)
// is taken as no signature: a stealer could otherwise choose to be
// "unknown". What it can't (a slow disk, ABA too busy, contents in the
// cloud) is provenance's Unknown.
func Unchecked(skip string) provenance.Result {
	why := ""
	switch skip {
	case SkipSlow:
		why, skip = provenance.UncheckedSlow, "checking it took too long"
	case SkipBusy:
		why = provenance.UncheckedBusy
	case SkipCrashed:
		why = provenance.UncheckedError
	case SkipCloud:
		why = provenance.UncheckedCloud
	case SkipOldWin:
		why = provenance.UncheckedUnsupported
	case "":
		skip = SkipFailed
	}
	return provenance.Result{Unknown: why != "", Unchecked: why, Error: "not checked: " + skip}
}

// Remote reports whether p names a file on another computer (a UNC or
// WebDAV path, or the network redirector's device), as opposed to a
// device on this one.
func Remote(p string) bool {
	l := strings.ToLower(p)
	switch {
	case strings.HasPrefix(l, `\\?\unc\`), strings.HasPrefix(l, `\device\mup\`), strings.HasPrefix(l, `\??\unc\`):
		return true
	case strings.HasPrefix(l, `\\?\`), strings.HasPrefix(l, `\\.\`), strings.HasPrefix(l, `\??\`), strings.HasPrefix(l, `\device\`):
		return false
	}
	return strings.HasPrefix(l, `\\`)
}

// NotLocalWord is why a path that isn't on a drive letter wasn't looked at.
func NotLocalWord(p string) string {
	if Remote(p) {
		return SkipRemote
	}
	return SkipNoDrive
}

// cloudTag reports whether a reparse tag is a cloud file's (OneDrive and
// other cloud storage placeholders: IO_REPARSE_TAG_CLOUD and _CLOUD_1-F).
func cloudTag(tag uint32) bool { return tag&0xFFFF0FFF == 0x9000001A }

// projfsTag is a Windows Projected File System placeholder's reparse tag
// (IO_REPARSE_TAG_PROJFS): like a cloud file, its contents come from a
// program when they're read.
const projfsTag = 0x9000001C

// placeholderTag reports whether a reparse tag is a placeholder's whose
// contents a program fetches (cloud files, ProjFS).
func placeholderTag(tag uint32) bool { return cloudTag(tag) || tag == projfsTag }

// recallAttrs: the file's contents aren't all on this PC (reading them
// would fetch them: FILE_ATTRIBUTE_RECALL_ON_OPEN, _RECALL_ON_DATA_ACCESS).
// Only the system sets these, unlike OFFLINE (`attrib +O`), which is a mark
// anyone can put on their file and means nothing by itself.
const recallAttrs = 0x40000 | 0x400000

const (
	attrDirectory = 0x10
	attrReparse   = 0x400
)

// contents says how a file with these attributes and reparse tag is read:
// skip (not at all: its contents aren't here, it's a folder, or a link) or
// filtered (through the filter that serves it: WOF, dedup). A placeholder
// whose contents are all here (an in-sync OneDrive file) is read as it is
// on disk, never through the program that fills it.
func contents(attrs, tag uint32) (skip string, filtered bool) {
	switch {
	case attrs&recallAttrs != 0:
		return SkipCloud, false
	case attrs&attrDirectory != 0:
		return SkipNotFile, false
	case attrs&attrReparse == 0:
		return "", false
	case placeholderTag(tag):
		return "", false
	case tag == 0 || linkTag(tag):
		return SkipLink, false
	}
	return "", true
}

// linkTag reports whether a reparse tag makes a link: its name-surrogate
// bit (junctions, symbolic links, mount points). Others (a WOF-compressed
// file, a deduplicated one) are a filter serving the file's contents.
func linkTag(tag uint32) bool { return tag&0x20000000 != 0 }

// MaxInFlight is how many bounded calls (Go, Bounded) may be running at
// once, given up on or not: past that, a new one is refused at once. A call
// that's given up on can't be taken back (a stuck read stays in the
// system), and each holds a thread: without a cap, stuck I/O could pile
// them up until the program dies at its thread limit.
const MaxInFlight = 32

var (
	inFlight atomic.Int32
	logf     atomic.Pointer[func(string, ...any)]
	loggedAt atomic.Int64
)

// SetLog has f told (at most once a minute) when a look is refused because
// MaxInFlight are under way.
func SetLog(f func(format string, a ...any)) { logf.Store(&f) }

// Go runs fn on its own, counted against MaxInFlight until it returns;
// false (fn not run) when that many are under way already. A panic in fn
// ends it (logged: see SetLog).
func Go(fn func()) bool {
	if n := inFlight.Add(1); n > MaxInFlight {
		inFlight.Add(-1)
		now := time.Now().Unix()
		if last := loggedAt.Load(); now-last >= 60 && loggedAt.CompareAndSwap(last, now) {
			if f := logf.Load(); f != nil && *f != nil {
				(*f)("ABA's file looks are all taken (%d under way, some stuck: a file that never answers): new ones are refused until they end", MaxInFlight)
			}
		}
		return false
	}
	go func() {
		defer inFlight.Add(-1)
		defer func() {
			if r := recover(); r != nil {
				if f := logf.Load(); f != nil && *f != nil {
					(*f)("PANIC in a file look: %v", r)
				}
			}
		}()
		fn()
	}()
	return true
}

// Bounded runs fn and returns what it returns, giving up after d (ok
// false, the zero value). The result comes back through a channel, so a
// call given up on can't write anything anyone reads.
func Bounded[T any](d time.Duration, fn func() T) (v T, ok bool) {
	v, skip := BoundedWhy(d, fn)
	return v, skip == ""
}

// BoundedWhy is Bounded, saying why it gave up: SkipSlow (it took longer
// than d) or SkipBusy (MaxInFlight under way: not run).
func BoundedWhy[T any](d time.Duration, fn func() T) (v T, skip string) {
	ch := make(chan T, 1)
	if !Go(func() { ch <- fn() }) {
		return v, SkipBusy
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case v = <-ch:
		return v, ""
	case <-t.C:
		return v, SkipSlow
	}
}
