package engine

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/trust"
)

// The final Linux run (osqueryi from /opt/osquery, typed in Konsole): a
// scanner the person installed reads its first secret (let go: the one
// look) and is held by the day's allowance at its second, before any
// sweep forms. Before this fix that hold had no "This is my scanner"
// ("it didn't go through many apps' files, as a scan does"); now it has,
// the rule it saves covers the scanner's next run, quietly, and the next
// run neither is held nor counts against anyone's allowance.
func TestScannerHeldByTheAllowanceIsOffered(t *testing.T) {
	heldScannerOffered(t, nil)
}

// heldScannerOffered is that case, with start (when not nil) setting up
// what started each run of the scanner (pid).
func heldScannerOffered(t *testing.T, start func(o *quitOps, pid uint32)) {
	t.Helper()
	e, o, scanner, all := scannerWorldWith(t, false)
	ownByPackage(t, scanner)
	// The evidence's two: the recovery phrase in Documents (the one look),
	// then a password list in the home folder (a second secret).
	home := filepath.Join(filepath.Dir(filepath.Dir(all[0])), "passwords.txt")
	st := config.NewState()
	ids := []string{"documents-passwords", "keepass", "seed-phrase", "backup-codes"}
	for i, id := range ids {
		st.Baits[id] = &config.BaitState{ID: id, Name: id, Files: []config.BaitFile{{Path: all[i], Audit: true}}}
	}
	st.Baits["desktop-passwords"] = &config.BaitState{ID: "desktop-passwords", Name: "password list in your home folder", Files: []config.BaitFile{{Path: home, Audit: true}}}
	e.mu.Lock()
	cfg0 := *e.cfg
	e.mu.Unlock()
	e.Configure(&cfg0, st)
	baits := []string{all[2], home, all[0], all[1], all[3]}
	const pid = 7201
	o.images[pid] = scanner
	if start != nil {
		start(o, pid)
	}
	var held *alerts.Alert
	for i, b := range baits {
		read(e, pid, scanner, b)
		if i == 0 {
			for _, a := range o.alerts() {
				if a.Tier == config.TierCritical {
					t.Fatalf("its first secret wasn't the one look: %s", alertWords(o.alerts()))
				}
			}
		}
		for _, a := range o.alerts() {
			if a.Verdict.Budget != nil {
				held = a
			}
		}
		if held != nil {
			break
		}
	}
	if held == nil {
		t.Fatalf("the allowance never held the scan: %s", alertWords(o.alerts()))
	}
	if len(held.Verdict.Swept) != 0 {
		t.Fatalf("a sweep formed before the hold (not the case this is about): %v", held.Verdict.Swept)
	}
	if !held.Verdict.Budget.Plain {
		t.Fatalf("the hold doesn't say nothing else was against it: %+v (%v)", held.Verdict.Budget, held.Verdict.Reasons)
	}
	if !trust.ScannerOffer(held) {
		_, why, _ := trust.ScannerRule(held)
		t.Fatalf("no \"This is my scanner\" at the hold: %s", why)
	}
	rule, why, _ := trust.ScannerRule(held)
	if why != "" || !rule.Scanner {
		t.Fatalf("rule %+v: %s", rule, why)
	}

	// The answer: the rule saved (as aba trust --scanner saves it).
	e.mu.Lock()
	cfg := *e.cfg
	e.mu.Unlock()
	cfg.Ignore = append(cfg.Ignore, rule)
	e.Configure(&cfg, st)

	// Its next run, with the allowance of its lineage already used up today
	// (the hold above, and what was let go before it): every bait quiet,
	// counted under its pass; nothing held; the allowance's record of the
	// day unchanged by it.
	units := func() int {
		e.budget.mu.Lock()
		defer e.budget.mu.Unlock()
		n := 0
		for _, us := range e.budget.lines {
			n += len(us)
		}
		return n
	}
	before, alertsBefore := units(), len(o.alerts())
	const next = 7202
	o.images[next] = scanner
	if start != nil {
		start(o, next)
	}
	for _, b := range baits {
		read(e, next, scanner, b)
	}
	if as := o.alerts(); len(as) != alertsBefore {
		t.Fatalf("the answered scanner's next run alerted: %s", alertWords(as[alertsBefore:]))
	}
	if n := coveredReads(e, o, next); n != len(baits) {
		t.Fatalf("its reads weren't counted under its pass: %d of %d", n, len(baits))
	}
	if after := units(); after != before {
		t.Fatalf("its reads changed the day's allowance record: %d units, then %d", before, after)
	}
}

// What stays: a program that doesn't qualify (a program of your own,
// unsigned, in a folder you can write to) gets no offer, whatever holds it.
func TestHeldOwnProgramGetsNoScannerOffer(t *testing.T) {
	e, o, own, _, baits := answeredWorld(t)
	const pid = 7203
	o.images[pid] = own
	for _, b := range baits {
		read(e, pid, own, b)
	}
	as := o.alerts()
	if len(as) == 0 {
		t.Fatal("not caught at all")
	}
	for _, a := range as {
		if trust.ScannerOffer(a) {
			t.Fatalf("a program of your own, unsigned, in your folder, was offered \"This is my scanner\": %s", alertWords([]*alerts.Alert{a}))
		}
	}
}

// ownByPackage makes path a package's file on Linux, as osquery's own
// package makes /opt/osquery's (the package database's file list, which
// provenance reads; the database's date moved so it is read again). Only
// where the tests run as root (the Linux container), and undone after.
func ownByPackage(t *testing.T, path string) {
	t.Helper()
	if runtime.GOOS != "linux" {
		return
	}
	const status = "/var/lib/dpkg/status"
	fi, err := os.Stat(status)
	if err != nil || os.Geteuid() != 0 {
		t.Skip("needs a dpkg database it may change (the Linux container)")
	}
	list := filepath.Join("/var/lib/dpkg/info", "aba-scantest.list")
	if err := os.WriteFile(list, []byte(filepath.Dir(path)+"\n"+path+"\n"), 0o644); err != nil {
		t.Skip(err)
	}
	was := fi.ModTime()
	os.Chtimes(status, time.Now(), time.Now().Add(time.Second))
	t.Cleanup(func() {
		os.Remove(list)
		os.Chtimes(status, time.Now(), was.Add(-time.Second)) // (a date of its own again: read afresh)
	})
}
