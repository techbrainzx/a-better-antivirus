package engine

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/trust"
)

// endedScanWorld: a signed scanner of a package, five baits (the
// allowance's units), and the shell window it's typed into.
func endedScanWorld(t *testing.T) (e *Engine, o *quitOps, scanner string, baits []string, st *config.State, shell procinfo.Ancestor) {
	t.Helper()
	e, o, scanner, all := scannerWorldWith(t, false)
	ownByPackage(t, scanner)
	home := filepath.Join(filepath.Dir(filepath.Dir(all[0])), "passwords.txt")
	st = config.NewState()
	ids := []string{"documents-passwords", "keepass", "seed-phrase", "backup-codes"}
	for i, id := range ids {
		st.Baits[id] = &config.BaitState{ID: id, Name: id, Files: []config.BaitFile{{Path: all[i], Audit: true}}}
	}
	st.Baits["desktop-passwords"] = &config.BaitState{ID: "desktop-passwords", Name: "password list in your home folder", Files: []config.BaitFile{{Path: home, Audit: true}}}
	e.mu.Lock()
	cfg0 := *e.cfg
	e.mu.Unlock()
	e.Configure(&cfg0, st)
	baits = []string{all[2], home, all[0], all[1], all[3]}
	if o.starts == nil {
		o.starts = map[uint32]procinfo.Ancestor{}
	}
	if o.gone == nil {
		o.gone = map[uint32]bool{}
	}
	if o.created == nil {
		o.created = map[uint32]int64{}
	}
	shell = procinfo.Ancestor{PID: 7100, Image: "/bin/zsh", CreateTime: 71000}
	if runtime.GOOS == "windows" {
		shell = o.anyParent[0] // (the starter the scanner world vouches for there)
	}
	o.starts[shell.PID] = shell
	return e, o, scanner, baits, st, shell
}

// The Mac look on 4h (block 3): osqueryi typed in Terminal read 47 baits in
// 8 seconds and had ended before ABA held it: its catch came for a run
// that had exited. That catch is offered "This is my scanner" as one held
// in time is (the same evidence; only not on ABA having been fast enough),
// and after the answer the scanner's next runs are quiet.
func TestEndedScannerHeldByTheAllowanceIsOffered(t *testing.T) {
	e, o, scanner, baits, st, shell := endedScanWorld(t)
	// run reads every bait of a run (pid); ended: it had ended before ABA
	// heard of any of them (ABA's record of process starts still has it).
	run := func(pid uint32, ended bool) {
		ct := int64(pid) * 10
		o.images[pid] = scanner
		o.created[pid] = ct
		o.starts[pid] = procinfo.Ancestor{PID: pid, Image: scanner, CreateTime: ct}
		o.parents[pid] = []procinfo.Ancestor{shell}
		o.gone[pid] = ended
		for _, b := range baits {
			e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: b, PID: pid, Image: scanner, Created: ct})
		}
	}
	run(7301, true)
	var held *alerts.Alert
	for _, a := range o.alerts() {
		if a.Tier == config.TierCritical {
			held = a
		}
	}
	if held == nil {
		t.Fatalf("the ended scan wasn't held to account at all: %s", alertWords(o.alerts()))
	}
	if !trust.ScannerOffer(held) {
		_, why, _ := trust.ScannerRule(held)
		t.Fatalf("no \"This is my scanner\" for the ended run: %s (%s; budget %+v)", why, alertWords([]*alerts.Alert{held}), held.Verdict.Budget)
	}
	rule, why, _ := trust.ScannerRule(held)
	if why != "" || !rule.Scanner {
		t.Fatalf("rule %+v: %s", rule, why)
	}
	// The answer (as aba trust --scanner saves it), then three more runs:
	// all quiet. (Heard while they run, as on the Mac after the first
	// check of the program; a run already gone at its first read gets no
	// pass, its code can't be checked then: scannerpass.go, unchanged.)
	e.mu.Lock()
	cfg := *e.cfg
	e.mu.Unlock()
	cfg.Ignore = append(cfg.Ignore, rule)
	e.Configure(&cfg, st)
	n := len(o.alerts())
	for _, pid := range []uint32{7302, 7303, 7304} {
		run(pid, false)
	}
	if as := o.alerts(); len(as) != n {
		t.Fatalf("the answered scanner's next runs alerted: %s", alertWords(as[n:]))
	}
}

// One run, one alert (the same Mac look): osqueryi's first read was still
// being judged when it ended, and its next reads, put down to the shell
// window it was typed into, gave a second alert naming zsh. A read of a
// run that ended joins that run's alert while it's on record or being
// made, when what's above it is the window it was typed into; never when
// it's another program (that is put down to as before), nor for another
// run.
func TestEndedRunsLaterReadJoinsItsAlert(t *testing.T) {
	e, o, scanner, baits, _, shell := endedScanWorld(t)
	tw := typedWindowOf
	t.Cleanup(func() { typedWindowOf = tw })
	typedWindowOf = func(_ *classify.Classifier, pid uint32, image string) (string, bool) {
		return "zsh in Terminal", pid == shell.PID && image == shell.Image
	}
	const pid, ct = 7401, int64(74010)
	o.images[pid] = scanner
	o.created[pid] = ct
	o.starts[pid] = procinfo.Ancestor{PID: pid, Image: scanner, CreateTime: ct}
	o.parents[pid] = []procinfo.Ancestor{shell}
	if e.JoinsOwnCatch(pid, ct, shell.PID, shell.Image) {
		t.Fatal("joined an alert that isn't there")
	}
	// Its first word still being judged (the 4h Mac: 9 seconds).
	made := e.startMaking(pid, ct)
	if !e.JoinsOwnCatch(pid, ct, shell.PID, shell.Image) {
		made()
		t.Fatal("a read of the run whose alert is being made doesn't join it")
	}
	made()
	e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: baits[0], PID: pid, Image: scanner, Created: ct})
	n := len(o.alerts())
	if n == 0 {
		t.Fatal("its first read made no alert")
	}
	for _, c := range []struct {
		name string
		pid  uint32
		ct   int64
		sp   uint32
		simg string
		want bool
	}{
		{"the window it was typed into", pid, ct, shell.PID, shell.Image, true},
		{"a program above it that isn't such a window", pid, ct, 7200, "/tmp/loader", false},
		{"another run with its number", pid, ct + 1, shell.PID, shell.Image, false},
	} {
		if got := e.JoinsOwnCatch(c.pid, c.ct, c.sp, c.simg); got != c.want {
			t.Fatalf("%s: joins %v, want %v", c.name, got, c.want)
		}
	}
	// Ended: its next reads, kept as its own (as the Mac's watcher now
	// keeps them), are lines in its one alert.
	o.gone[pid] = true
	for _, b := range baits[1:] {
		e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: b, PID: pid, Image: scanner, Created: ct, Exited: true})
	}
	if as := o.alerts(); len(as) != n {
		t.Fatalf("one run gave %d alerts: %s", len(as), alertWords(as))
	}
}

// A scan goes through every kind of secret: a browser's folder, a wallet,
// your password files, within seconds. Under your scanner's pass that is
// covered as each read is (Mac look on 4h: after "This is my scanner",
// osquery's next run was caught for "unrelated kinds of secrets" while each
// of its reads was let go under the rule). Without the rule, or once the
// pass has ended, it is still a sweep of kinds.
func TestScannerPassCoversAKindSweep(t *testing.T) {
	for _, rule := range []bool{true, false} {
		t.Run(map[bool]string{true: "your scanner", false: "no rule"}[rule], func(t *testing.T) {
			e, o, scanner, files := scannerWorldWith(t, rule)
			ownByPackage(t, scanner)
			wallet := filepath.Join(filepath.Dir(files[0]), "exodus.wallet")
			e.mu.Lock()
			cfg := *e.cfg
			e.mu.Unlock()
			st := config.NewState()
			for i, id := range []string{"documents-passwords", "keepass", "seed-phrase", "backup-codes"} {
				st.Baits[id] = &config.BaitState{ID: id, Name: id, Files: []config.BaitFile{{Path: files[i], Audit: true}}}
			}
			st.Baits["exodus"] = &config.BaitState{ID: "exodus", Name: "Exodus wallet", Files: []config.BaitFile{{Path: wallet, Audit: true}}}
			e.Configure(&cfg, st)
			const pid = 7601
			o.images[pid] = scanner
			read(e, pid, scanner, files[0])
			read(e, pid, scanner, wallet)
			kinds := 0
			for _, a := range o.alerts() {
				if strings.Contains(alertWords([]*alerts.Alert{a}), "unrelated kinds of secrets") {
					kinds++
				}
			}
			if rule && kinds != 0 {
				t.Fatalf("your scanner's scan was caught as a sweep of kinds: %s", alertWords(o.alerts()))
			}
			if !rule && kinds == 0 {
				t.Fatalf("without the rule, no sweep of kinds: %s", alertWords(o.alerts()))
			}
		})
	}
}

// A run of your scanner that ends while its reads' words still trail (the
// Mac's events come seconds late): a late read of another kind is covered
// by the pass on record, as at 3bb802e9, never a sweep of kinds, and the
// pass isn't ended for "other code was loaded into it" because the ended
// run's settings can't be read any more (the independent look at round 3).
func TestEndedScannerLateReadOfAnotherKindIsQuiet(t *testing.T) {
	e, o, scanner, files := scannerWorldWith(t, true)
	ownByPackage(t, scanner)
	wallet := filepath.Join(filepath.Dir(files[0]), "exodus.wallet")
	e.mu.Lock()
	cfg := *e.cfg
	e.mu.Unlock()
	st := config.NewState()
	for i, id := range []string{"documents-passwords", "keepass", "seed-phrase", "backup-codes"} {
		st.Baits[id] = &config.BaitState{ID: id, Name: id, Files: []config.BaitFile{{Path: files[i], Audit: true}}}
	}
	st.Baits["exodus"] = &config.BaitState{ID: "exodus", Name: "Exodus wallet", Files: []config.BaitFile{{Path: wallet, Audit: true}}}
	e.Configure(&cfg, st)
	const pid = 7611
	o.images[pid] = scanner
	ct := o.CreateTime(pid)
	read(e, pid, scanner, files[0]) // (covered while it runs)
	if as := o.alerts(); len(as) != 0 {
		t.Fatalf("caught while it scanned: %s", alertWords(as))
	}
	// It ends; its settings can't be read any more; the wallet's word comes.
	env := procEnviron
	t.Cleanup(func() { procEnviron = env })
	procEnviron = func(uint32) []string { return nil }
	o.gone[pid] = true
	e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: wallet, PID: pid, Image: scanner, Created: ct, Exited: true})
	if as := o.alerts(); len(as) != 0 {
		t.Fatalf("the ended scan's late read was caught: %s", alertWords(as))
	}
	o.logMu.Lock()
	defer o.logMu.Unlock()
	for _, l := range o.logs {
		if strings.Contains(l, "other code was loaded into it") {
			t.Fatalf("its pass was ended for loaded code: %s", l)
		}
	}
}
