package engine

import (
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// scannerWorld: answeredWorld with "This is my scanner" said about a
// scanner its maker installed for everyone (macOS: a Developer ID app in
// Applications; Windows: Program Files, its publisher; Linux: a folder
// only root can write to, its package), started by the system, with a
// plain environment and only its own code.
func scannerWorld(t *testing.T) (e *Engine, o *quitOps, scanner string, baits []string) {
	t.Helper()
	return scannerWorldWith(t, true)
}

// scannerWorldWith: scannerWorld, with "This is my scanner" said (rule) or
// not: the same world without it is what a run with no pass gets.
func scannerWorldWith(t *testing.T, rule bool) (e *Engine, o *quitOps, scanner string, baits []string) {
	t.Helper()
	e, o, _, _, baits = answeredWorld(t)
	var sig provenance.Result
	var maker string
	switch runtime.GOOS {
	case "darwin":
		scanner, maker = "/Applications/ScanPro.app/Contents/MacOS/ScanPro", "(ABCDE12345)"
		sig = provenance.Result{Signed: true, Valid: true, Signer: "Example Scan Ltd (ABCDE12345)"}
	case "windows":
		scanner, maker = `C:\Program Files\ScanPro\scanpro.exe`, "Example Scan Ltd"
		sig = provenance.Result{Signed: true, Valid: true, Signer: maker}
	default:
		if os.Geteuid() != 0 {
			t.Skip("needs a folder only root can write to (the Linux container runs as root)")
		}
		dir, err := os.MkdirTemp("/opt", "aba-scanpro-")
		if err != nil {
			t.Skip(err)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
		scanner, maker = filepath.Join(dir, "scanpro"), "scanpro"
		if err := os.WriteFile(scanner, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
		sig = provenance.Result{Signed: true, Valid: true, Signer: maker}
	}
	o.sigs[scanner] = sig
	if runtime.GOOS == "windows" {
		// (Started by Windows' service manager, as a scheduled scan is: a
		// starter ABA can see and vouches for.)
		o.anyParent = []procinfo.Ancestor{{PID: 600, CreateTime: 6000, Image: `C:\Windows\System32\services.exe`}}
	}
	env, code, maps := procEnviron, procCodeFiles, procCodeMaps
	t.Cleanup(func() { procEnviron, procCodeFiles, procCodeMaps = env, code, maps })
	procEnviron = func(uint32) []string { return []string{"PATH=/usr/bin:/bin"} }
	procCodeFiles = func(pid uint32) ([]string, error) { return []string{scanner}, nil }
	procCodeMaps = func(pid uint32) ([]procinfo.Mapped, error) {
		return []procinfo.Mapped{{Path: scanner, Dev: 1, Ino: 1}}, nil
	}
	e.mu.Lock()
	cfg := *e.cfg
	e.mu.Unlock()
	st := config.NewState()
	for i, id := range []string{"documents-passwords", "keepass", "seed-phrase", "backup-codes"} {
		st.Baits[id] = &config.BaitState{ID: id, Name: id, Files: []config.BaitFile{{Path: baits[i], Audit: true}}}
	}
	if rule {
		cfg.Ignore = append(cfg.Ignore, config.IgnoreRule{Path: scanner, Signer: maker, Scanner: true, Note: "your scanner"})
	}
	e.Configure(&cfg, st)
	return e, o, scanner, baits
}

func writeBait(e *Engine, pid uint32, image, path string) {
	e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpWrite, Path: path, PID: pid, Image: image})
}

// waitAlerts waits (the network watch's work is in the background) until
// an alert says what want says.
func waitAlerts(t *testing.T, o *quitOps, want string) []*alerts.Alert {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		as := o.alerts()
		if strings.Contains(alertWords(as), want) {
			return as
		}
		if time.Now().After(deadline) {
			t.Fatalf("no alert saying %q: %s", want, alertWords(as))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// noPassTier: the highest tier the same n reads by the scanner get in
// the same world with no "This is my scanner" ("" no alert), started by
// starter when it isn't "". What the reads are, judged with no pass.
func noPassTier(t *testing.T, n int, starter string) config.Tier {
	t.Helper()
	e, o, own, baits := scannerWorldWith(t, false)
	const pid = 7900
	o.images[pid] = own
	if starter != "" {
		o.images[pid-1] = starter
		o.parents[pid] = []procinfo.Ancestor{{PID: pid - 1, CreateTime: o.CreateTime(pid - 1), Image: starter}}
	}
	for _, b := range baits[:n] {
		read(e, pid, own, b)
	}
	return topTier(o.alerts())
}

func topTier(as []*alerts.Alert) config.Tier {
	var top config.Tier
	for _, a := range as {
		if top == "" || a.Tier.Rank() > top.Rank() {
			top = a.Tier
		}
	}
	return top
}

// sweptAll: one alert lists every bait the run read, judged as they are
// together with no pass: at least the tier the same reads get in this
// world with no "This is my scanner" (noPassTier). On macOS and Linux
// that is critical (a scan's reads of every bait, by a program nobody
// let read them); on Windows a signed program in Program Files reading
// plain files is "looks legitimate" with or without the rule.
func sweptAll(t *testing.T, as []*alerts.Alert, n int) {
	t.Helper()
	want := noPassTier(t, n, "")
	if runtime.GOOS != "windows" {
		want = config.TierCritical
	}
	for _, a := range as {
		if len(a.Baits) >= n && (want == "" || a.Tier.Rank() >= want.Rank()) {
			return
		}
	}
	for _, a := range as {
		t.Logf("alert %s [%s] swept %v baits %d", a.Title, a.Tier, a.Verdict.Swept, len(a.Baits))
	}
	t.Fatalf("the reads under the pass weren't judged together (want one alert listing all %d, at least %q)", n, want)
}

// coveredReads: how many bait reads by run pid the pass covered.
func coveredReads(e *Engine, o *quitOps, pid uint32) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	if r := e.scannerRuns[strikeKey{pid, o.CreateTime(pid)}]; r != nil {
		return len(r.read)
	}
	return 0
}

// stillFrozen: what was frozen and never let go.
func stillFrozen(o *quitOps) []uint32 {
	o.mu.Lock()
	defer o.mu.Unlock()
	n := map[uint32]int{}
	for _, p := range o.suspended {
		n[p]++
	}
	for _, p := range o.resumed {
		n[p]--
	}
	var out []uint32
	for p, c := range n {
		if c > 0 {
			out = append(out, p)
		}
	}
	return out
}

// "This is my scanner": a scan's reads of every bait are quiet; the
// pass covers reads only, and the first write ends it for that run: the
// write is judged, the reads before it with it as the sweep they were,
// and every bait it reads after (said in the alert). Another run of the
// same scanner still has its pass.
func TestScannerPassEndsOnTheFirstWrite(t *testing.T) {
	e, o, own, baits := scannerWorld(t)
	o.images[7001] = own
	for _, b := range baits {
		read(e, 7001, own, b)
	}
	if as := o.alerts(); len(as) != 0 {
		t.Fatalf("your scanner's scan was caught: %s", alertWords(as))
	}
	// (Held a moment at most, before its signature is known, then let go:
	// a rule by its maker covers it once that is checked.)
	if held := stillFrozen(o); len(held) != 0 {
		t.Fatalf("your scanner was left frozen: %v", held)
	}
	writeBait(e, 7001, own, baits[0])
	as := o.alerts()
	if len(as) == 0 {
		t.Fatalf("a write by your scanner was let through")
	}
	sweptAll(t, as, len(baits))
	read(e, 7001, own, baits[1])
	said := alertWords(o.alerts())
	if !strings.Contains(said, "no longer only scanning") {
		t.Fatalf("its reads after the write aren't judged with why: %s", said)
	}
	// Another run (its next scan) is a scan again.
	before := len(o.alerts())
	o.images[7002] = own
	read(e, 7002, own, baits[2])
	if n := len(o.alerts()); n != before {
		t.Fatalf("a new run of your scanner was caught: %s", alertWords(o.alerts()))
	}
}

// Any contact by the run, through the network watch's own path
// (Contacted), ends the pass: a name looked up or a connection, by the
// scanner during its sweep, by a program it started, or by the scanner
// after its sweep. The reads it made under the pass are then judged as
// the sweep they were: one critical alert listing them, the run frozen.
func TestScannerPassEndsOnAnyContact(t *testing.T) {
	addr := netip.MustParseAddrPort("93.184.215.14:443")
	cases := []struct {
		name  string
		reads int // baits read before the contact
		child bool
		c     func(pid uint32) Contact
		says  string
	}{
		{"a lookup during the sweep", 2, false, func(pid uint32) Contact {
			return Contact{PID: pid, Name: "update.scanpro.example", Lookup: true}
		}, "looked up update.scanpro.example"},
		{"a connection by a program it started", 3, true, func(pid uint32) Contact { return Contact{PID: pid, Addr: addr} }, "a program it started"},
		{"a connection after the sweep, by the same run", 4, false, func(pid uint32) Contact {
			return Contact{PID: pid, Name: "cdn.example.net", Addr: addr}
		}, "connected to cdn.example.net"},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, o, own, baits := scannerWorld(t)
			pid := uint32(7100 + 10*i)
			o.images[pid] = own
			for _, b := range baits[:tc.reads] {
				read(e, pid, own, b)
			}
			if as := o.alerts(); len(as) != 0 {
				t.Fatalf("caught before any contact: %s", alertWords(as))
			}
			from := pid
			if tc.child {
				from = pid + 1
				o.images[from] = filepath.Join(filepath.Dir(own), "scanpro-helper")
				o.parents[from] = []procinfo.Ancestor{{PID: pid, CreateTime: o.CreateTime(pid), Image: own}}
			}
			c := tc.c(from)
			c.At = time.Now()
			e.Contacted(c)
			as := waitAlerts(t, o, tc.says)
			sweptAll(t, as, tc.reads)
			if !strings.Contains(alertWords(as), "no longer only scanning") {
				t.Fatalf("the alert doesn't say the pass ended: %s", alertWords(as))
			}
			// (Frozen when what its reads are together is critical: always
			// on macOS and Linux, sweptAll; on Windows not for plain files
			// read by a signed program in Program Files, rule or none.)
			frozen := false
			o.mu.Lock()
			for _, s := range o.suspended {
				frozen = frozen || s == pid
			}
			o.mu.Unlock()
			if !frozen && topTier(as) == config.TierCritical {
				t.Fatalf("the run whose pass ended isn't frozen: %v", o.suspended)
			}
		})
	}
}

// Started by a program nobody vouches for (MS-1, the re-check's borrowing
// case): the approved scanner gets no pass for that run, and its reads are
// judged as the sweep they are.
func TestScannerPassIsNotBorrowedByItsStarter(t *testing.T) {
	if runtime.GOOS != "windows" {
		// (macOS and Linux judge what started a program from the system's
		// own view of its processes, which this made-up world hasn't got:
		// classify's TestScannerPassNeedsAVouchedStartEveryRun is this test
		// there, through the same verdict.)
		t.Skip("the chain is the system's own here: see classify")
	}
	e, o, own, baits := scannerWorld(t)
	borrower := filepath.Join(t.TempDir(), "helper")
	if runtime.GOOS == "windows" {
		borrower += ".exe"
	}
	if err := os.WriteFile(borrower, []byte("y"), 0o755); err != nil {
		t.Fatal(err)
	}
	o.images[7300] = borrower
	o.images[7301] = own
	o.parents[7301] = []procinfo.Ancestor{{PID: 7300, CreateTime: o.CreateTime(7300), Image: borrower}}
	for _, b := range baits {
		read(e, 7301, own, b)
	}
	if n := coveredReads(e, o, 7301); n != 0 {
		t.Fatalf("a program nobody vouches for had your scanner read %d bait(s) for it under the pass", n)
	}
	// (judged as the same reads with no rule at all)
	if got, want := topTier(o.alerts()), noPassTier(t, len(baits), borrower); got != want {
		t.Fatalf("its reads were judged %q, with no rule %q: %s", got, want, alertWords(o.alerts()))
	}
}

// A copy of your scanner elsewhere, or a program with its name, gets no
// pass; nor your scanner with code slipped in (a loader setting).
func TestScannerPassIsNotBorrowed(t *testing.T) {
	e, o, own, baits := scannerWorld(t)
	copyOf := filepath.Join(t.TempDir(), filepath.Base(own))
	if err := os.WriteFile(copyOf, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	o.sigs[copyOf] = o.sigs[own] // (the very same program, elsewhere)
	o.images[7201] = copyOf
	read(e, 7201, copyOf, baits[0])
	if len(o.alerts()) == 0 {
		t.Fatalf("a copy of your scanner elsewhere was let through")
	}
	procEnviron = func(pid uint32) []string {
		if pid == 7202 {
			return []string{"PATH=/usr/bin", "LD_PRELOAD=/tmp/x.so", "DYLD_INSERT_LIBRARIES=/tmp/x.dylib"}
		}
		return []string{"PATH=/usr/bin"}
	}
	o.images[7202] = own
	n := len(o.alerts())
	read(e, 7202, own, baits[1])
	if len(o.alerts()) == n {
		t.Fatalf("your scanner with a loader setting in its environment was let through: %s", alertWords(o.alerts()))
	}
}

// A scan takes as long as it takes (B2): a run under the pass is watched
// for as long as it runs, so a connection 11 minutes or 3 hours into the
// scan still ends the pass, with the one alert listing its covered reads.
// A run that has exited is dropped from the watch.
func TestScannerPassWatchedForTheWholeScan(t *testing.T) {
	base := time.Now()
	later := func(t *testing.T, d time.Duration) {
		was := strikeNow
		strikeNow = func() time.Time { return base.Add(d) }
		t.Cleanup(func() { strikeNow = was })
	}
	watched := func(e *Engine, pid uint32) bool {
		for _, a := range e.Watched() {
			if a.PID == pid {
				return true
			}
		}
		return false
	}
	for i, d := range []time.Duration{11 * time.Minute, 3 * time.Hour} {
		t.Run(d.String(), func(t *testing.T) {
			e, o, own, baits := scannerWorld(t)
			pid := uint32(7400 + 10*i)
			o.images[pid] = own
			later(t, 0)
			for _, b := range baits {
				read(e, pid, own, b)
			}
			if as := o.alerts(); len(as) != 0 {
				t.Fatalf("caught before any contact: %s", alertWords(as))
			}
			later(t, d)
			if !watched(e, pid) || !e.Striking() {
				t.Fatalf("a scan under the pass isn't watched %s in", d)
			}
			e.Contacted(Contact{PID: pid, Name: "cdn.example.net", Addr: netip.MustParseAddrPort("93.184.215.14:443"), At: base.Add(d)})
			as := waitAlerts(t, o, "connected to cdn.example.net")
			sweptAll(t, as, len(baits))
		})
	}
	t.Run("a run that has exited is dropped", func(t *testing.T) {
		e, o, own, baits := scannerWorld(t)
		const pid = 7450
		o.images[pid] = own
		later(t, 0)
		for _, b := range baits {
			read(e, pid, own, b)
		}
		later(t, 11*time.Minute)
		if !watched(e, pid) {
			t.Fatalf("not watched while it runs")
		}
		o.gone[pid] = true
		if watched(e, pid) {
			t.Fatalf("a run that has exited is still watched")
		}
		e.mu.Lock()
		n := len(e.strikes)
		e.mu.Unlock()
		if n != 0 || e.Striking() {
			t.Fatalf("%d first strike(s) kept after the run exited", n)
		}
	})
}

// Other code loaded into your scanner's run (R7-2) is seen at its next bait
// read: that ends the pass for the run as a contact does (one alert listing
// every bait it read, the earlier ones included), and nothing it reads
// later is covered, also once that code is gone.
func TestScannerPassEndsWhenOtherCodeIsLoaded(t *testing.T) {
	e, o, own, baits := scannerWorld(t)
	if len(baits) < 4 {
		t.Fatalf("want 4 baits, have %d", len(baits))
	}
	const pid = 7500
	o.images[pid] = own
	for _, b := range baits[:3] {
		read(e, pid, own, b)
	}
	if as := o.alerts(); len(as) != 0 {
		t.Fatalf("caught before any code was loaded: %s", alertWords(as))
	}
	if n := coveredReads(e, o, pid); n != 3 {
		t.Fatalf("%d covered reads, want 3", n)
	}
	loaded := true
	plugin := loadPlugin(t, pid, own, &loaded)
	read(e, pid, own, baits[3])
	as := o.alerts()
	sweptAll(t, as, 4)
	// (The alert says why, naming what was loaded: R8-2.)
	// (alertWords quotes the reasons: a Windows path's backslashes come out doubled.)
	if said := strings.ReplaceAll(alertWords(as), `\\`, `\`); !strings.Contains(said, "no longer only scanning: other code was loaded into it") || !strings.Contains(said, plugin) {
		t.Fatalf("the alert doesn't say other code (%s) ended your scanner's pass: %s", plugin, said)
	}
	if why, _ := func() (string, int) {
		e.mu.Lock()
		defer e.mu.Unlock()
		r := e.scannerRuns[strikeKey{pid, o.CreateTime(pid)}]
		if r == nil {
			return "", 0
		}
		return r.ended, len(r.read)
	}(); !strings.Contains(why, "other code was loaded into it") {
		t.Fatalf("the pass didn't end for the code loaded into it: %q", why)
	}
	// The code gone again: still no pass for this run.
	loaded = false
	read(e, pid, own, baits[0])
	if n := coveredReads(e, o, pid); n != 3 {
		t.Fatalf("a read after the pass ended was covered (%d covered reads)", n)
	}
}

// The classifier the engine builds is given what your scanner's check
// needs: its environment, the code files (Windows) and what it has mapped
// as code (macOS). Without them every scanner run is refused, quietly ("ABA
// can't see the code it runs"), and the button stops working: a merge that
// drops one of these from the classifier's setup in engine.go fails here,
// by name.
func TestScannerCheckIsWired(t *testing.T) {
	e, _, _, _ := scannerWorld(t)
	e.mu.Lock()
	cls := e.classifier
	e.mu.Unlock()
	if cls == nil {
		t.Fatal("no classifier")
	}
	for name, missing := range map[string]bool{
		"Environ":   cls.Environ == nil,
		"CodeFiles": cls.CodeFiles == nil,
		"CodeMaps":  cls.CodeMaps == nil,
	} {
		if missing {
			t.Errorf("the engine's classifier has no %s: every run of your scanner would be refused", name)
		}
	}
}

// loadPlugin has code from a folder the person owns loaded into run pid
// while *loaded: a plug-in file (macOS: mapped as code; Windows: among its
// code files), or on Linux a loader setting (its library check reads the
// system's own view). What the alert should name.
func loadPlugin(t *testing.T, pid uint32, own string, loaded *bool) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	plugin := filepath.Join(dir, "plugin.dylib")
	if runtime.GOOS == "windows" {
		plugin = filepath.Join(dir, "plugin.dll")
	}
	if err := os.WriteFile(plugin, []byte("plug-in"), 0o755); err != nil {
		t.Fatal(err)
	}
	switch runtime.GOOS {
	case "darwin":
		m := procinfo.Mapped{Path: plugin}
		m.Dev, m.Ino = fileID(t, plugin)
		procCodeMaps = func(p uint32) ([]procinfo.Mapped, error) {
			if p == pid && *loaded {
				return []procinfo.Mapped{{Path: own, Dev: 1, Ino: 1}, m}, nil
			}
			return []procinfo.Mapped{{Path: own, Dev: 1, Ino: 1}}, nil
		}
	case "windows":
		procCodeFiles = func(p uint32) ([]string, error) {
			if p == pid && *loaded {
				return []string{own, plugin}, nil
			}
			return []string{own}, nil
		}
	default:
		procEnviron = func(p uint32) []string {
			if p == pid && *loaded {
				return []string{"PATH=/usr/bin:/bin", "LD_PRELOAD=" + plugin}
			}
			return []string{"PATH=/usr/bin:/bin"}
		}
		return "LD_PRELOAD"
	}
	return plugin
}
