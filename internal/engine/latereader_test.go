package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
)

// The final Mac run (check 5b): a scanner run's reads were quiet, but the
// event for one more read reached ABA after the run had ended, and the
// Mac put it down to the shell that started it. Here: what ABA recorded
// while the reader lived decides about its late read (KnownReader, which
// the Mac asks before it puts anything down to the starter).

// lateRead: a read event for pid that arrived after it had ended (no
// process left: its start time from the event, flagged exited).
func lateRead(e *Engine, o *quitOps, pid uint32, ct int64, image, path string) {
	o.gone[pid] = true
	e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: path, PID: pid, Image: image, Created: ct, Exited: true})
}

// An answered scanner's run read under its pass, then ended; the event
// for its next read came late. It is known (the run's pass, on record)
// and its late read is quiet: covered by the pass like its other reads.
func TestLateReadOfYourScannersRunIsQuiet(t *testing.T) {
	e, o, scanner, baits := scannerWorld(t)
	const pid = 7101
	o.images[pid] = scanner
	ct := o.CreateTime(pid)
	read(e, pid, scanner, baits[0])
	if n := coveredReads(e, o, pid); n != 1 {
		t.Fatalf("the live read wasn't covered by the pass (%d)", n)
	}
	o.gone[pid] = true
	known, why := e.KnownReader(pid, ct, scanner, baits[1])
	if !known || !strings.Contains(why, "scanner") {
		t.Fatalf("an ended run of your scanner, with its pass on record, isn't known: %v %q", known, why)
	}
	lateRead(e, o, pid, ct, scanner, baits[1])
	if as := o.alerts(); len(as) != 0 {
		t.Fatalf("the late read of your scanner's run alerted: %s", alertWords(as))
	}
	e.mu.Lock()
	r := e.scannerRuns[strikeKey{pid, ct}]
	e.mu.Unlock()
	if r == nil || r.ended != "" || len(r.read) != 2 {
		t.Fatalf("the late read wasn't counted under the run's pass: %+v", r)
	}
}

// The same run's late WRITE still ends its pass and is judged: a late
// event is never a way around what a write means.
func TestLateWriteOfYourScannersRunEndsThePass(t *testing.T) {
	e, o, scanner, baits := scannerWorld(t)
	const pid = 7102
	o.images[pid] = scanner
	ct := o.CreateTime(pid)
	read(e, pid, scanner, baits[0])
	o.gone[pid] = true
	e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpWrite, Path: baits[1], PID: pid, Image: scanner, Created: ct, Exited: true})
	e.mu.Lock()
	r := e.scannerRuns[strikeKey{pid, ct}]
	e.mu.Unlock()
	if r == nil || r.ended == "" {
		t.Fatalf("a late write didn't end the run's pass: %+v", r)
	}
	if as := o.alerts(); len(as) == 0 {
		t.Fatal("a late write by the run wasn't judged")
	}
	if known, _ := e.KnownReader(pid, ct, scanner, baits[2]); known {
		t.Fatal("a run whose pass ended is still known for its late reads")
	}
}

// A run of the scanner that read nothing while ABA watched has no pass on
// record: its late read is not known by the pass (what the program is
// decides, as for any reader).
func TestLateReadNeedsThePassOnRecord(t *testing.T) {
	e, o, scanner, baits := scannerWorld(t)
	const pid = 7103
	o.images[pid] = scanner
	ct := o.CreateTime(pid)
	o.gone[pid] = true
	e.mu.Lock()
	on := e.scannerPassOnRecordedLocked(strikeKey{pid, ct})
	e.mu.Unlock()
	if on {
		t.Fatal("a run with no read seen has a pass on record")
	}
	if e.lateScannerRead(pid, ct, scanner, "documents-passwords", baits[0]) {
		t.Fatal("a run with no pass on record was covered")
	}
}

// A program the person said is theirs ("It's mine", for good) read and
// ended before its event came: known, and its late read is quiet.
func TestLateReadOfAVouchedProgramIsKnown(t *testing.T) {
	e, o, own, bait := quitEngine(t)
	const pid = 7104
	e.mu.Lock()
	cfg := *e.cfg
	e.mu.Unlock()
	st := config.NewState()
	st.Baits["documents-passwords"] = &config.BaitState{ID: "documents-passwords", Name: "password list in Documents", Files: []config.BaitFile{{Path: bait, Audit: true}}}
	cfg.Ignore = append(cfg.Ignore, config.IgnoreRule{Path: own, Note: "mine"})
	e.Configure(&cfg, st)
	o.gone[pid] = true
	known, why := e.KnownReader(pid, 77, own, bait)
	if !known {
		t.Fatalf("a program you vouched for isn't known after it ended (%q)", why)
	}
	lateRead(e, o, pid, 77, own, bait)
	if as := o.alerts(); len(as) != 0 {
		t.Fatalf("the late read of a vouched program alerted: %s", alertWords(as))
	}
}

// A program ABA knows nothing good of (the fast read-and-exit stealer)
// is not known: it stays caught, and the alert is about it by name, never
// about something else reading.
func TestLateReadOfAnUnknownProgramStaysCaught(t *testing.T) {
	e, o, own, bait := quitEngine(t)
	const pid = 7105
	o.gone[pid] = true
	if known, why := e.KnownReader(pid, 77, own, bait); known {
		t.Fatalf("an unknown ended program is known: %q", why)
	}
	lateRead(e, o, pid, 77, own, bait)
	as := o.alerts()
	if len(as) == 0 {
		t.Fatal("an unknown program's late read wasn't caught")
	}
	for _, a := range as {
		if a.Process == nil || !strings.Contains(filepath.Base(a.Process.Image), "updater7") || !strings.Contains(a.ShownName(), "updater7") {
			t.Fatalf("the alert isn't about the program that read: %+v (%s)", a.Process, a.ShownName())
		}
	}
}

// Nothing to go on (no start time, no file, not a bait): never known.
func TestKnownReaderNeedsTheRecord(t *testing.T) {
	e, _, own, bait := quitEngine(t)
	for _, c := range []struct {
		pid      uint32
		ct       int64
		img, pth string
	}{{0, 7, own, bait}, {7106, 0, own, bait}, {7106, 7, "", bait}, {7106, 7, own, own}} {
		if known, _ := e.KnownReader(c.pid, c.ct, c.img, c.pth); known {
			t.Fatalf("known with %+v", c)
		}
	}
}

// stuckSigOps: a signature check that doesn't come back until released;
// VerifyWithin bounds it as the Mac's and Linux's do (safefile.Signature).
type stuckSigOps struct {
	*quitOps
	release chan struct{}
}

func (s *stuckSigOps) Verify(p string) provenance.Result {
	<-s.release
	return s.quitOps.Verify(p)
}

func (s *stuckSigOps) VerifyWithin(p string, d time.Duration) provenance.Result {
	r, skip := safefile.BoundedWhy(d, func() provenance.Result { return s.Verify(p) })
	if skip != "" {
		return safefile.Unchecked(skip)
	}
	return r
}

// The Mac asks KnownReader on its watch's reading goroutine, which handles
// no other file event meanwhile (Mac look 3 on 4i: the watch was held for
// 15 minutes). A signature check that doesn't come back must not hold it:
// the answer comes within the limit, and an unknown program stays not
// known (never "looks legitimate" for a check that didn't finish).
func TestKnownReaderDoesNotWaitForAStuckSignatureCheck(t *testing.T) {
	defer func(d time.Duration) { lateReaderSig = d }(lateReaderSig)
	lateReaderSig = 200 * time.Millisecond
	o := &stuckSigOps{quitOps: &quitOps{realOps: newRealOps(), gone: map[uint32]bool{}}, release: make(chan struct{})}
	defer close(o.release)
	e := New(o, 1)
	cfg := config.Default()
	cfg.User = realUser()
	cfg.RealDataGuard = false
	cfg.InstantFreeze = false
	bait := filepath.Join(realUser().Documents, "passwords.txt")
	st := config.NewState()
	st.Baits["documents-passwords"] = &config.BaitState{ID: "documents-passwords", Name: "password list in Documents", Files: []config.BaitFile{{Path: bait, Audit: true}}}
	e.Configure(cfg, st)
	own := filepath.Join(t.TempDir(), "updater7")
	if err := os.WriteFile(own, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	const pid = 7107
	o.gone[pid] = true
	type answer struct {
		known bool
		why   string
	}
	got := make(chan answer, 1)
	go func() {
		k, w := e.KnownReader(pid, 77, own, bait)
		got <- answer{k, w}
	}()
	select {
	case a := <-got:
		if a.known {
			t.Fatalf("an unknown program whose signature check didn't finish is known: %q", a.why)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("KnownReader waited for a signature check that didn't come back")
	}
}
