package engine

// "Protect my real data" (realread.go), with fake event sequences: what a
// read of a real store does, switch on and off, for the programs it must
// never stop. Runs on every system (Linux in Docker: see the memory notes);
// each system's own programs and folders are used.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	_ "github.com/vulnix0x4/a-better-antivirus/internal/baits/baitstest"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/hosted"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
	"github.com/vulnix0x4/a-better-antivirus/internal/trust"
)

// realOps is a whole fake system for the real-data tests: every call is
// counted (calls), so a test can say nothing at all was asked.
type realOps struct {
	mu        sync.Mutex
	callMu    sync.Mutex
	stateMu   sync.Mutex
	calls     []string
	images    map[uint32]string
	parents   map[uint32][]procinfo.Ancestor // (what started each, nearest first)
	cmds      map[uint32]string              // (each one's command line, where a test says)
	sigs      map[string]provenance.Result
	suspended []uint32
	resumed   []uint32
	blocked   []string
	saved     map[string]*alerts.Alert
	told      []string
	state     *config.State
	noFreeze  bool // SuspendTree fails (the process is ending)
	logs      []string
}

func newRealOps() *realOps {
	return &realOps{images: map[uint32]string{}, sigs: map[string]provenance.Result{}, saved: map[string]*alerts.Alert{}, state: config.NewState()}
}

func (f *realOps) call(name string) {
	f.callMu.Lock()
	f.calls = append(f.calls, name)
	f.callMu.Unlock()
}

func (f *realOps) ImagePath(pid uint32) (string, error) {
	f.call("ImagePath")
	if img, ok := f.images[pid]; ok {
		return img, nil
	}
	return "", fmt.Errorf("gone")
}
func (f *realOps) CreateTime(pid uint32) int64 { f.call("CreateTime"); return int64(pid) * 10 }
func (f *realOps) Verify(p string) provenance.Result {
	f.call("Verify")
	if s, ok := f.sigs[p]; ok {
		return s
	}
	return provenance.Result{Error: "not signed"}
}
func (f *realOps) VerifyWithin(p string, _ time.Duration) provenance.Result { return f.Verify(p) }
func (f *realOps) SuspendTree(pid uint32) ([]uint32, error) {
	f.call("SuspendTree")
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.noFreeze {
		return nil, errors.New("NtSuspendProcess: NTSTATUS 0xc000010a")
	}
	f.suspended = append(f.suspended, pid)
	return []uint32{pid}, nil
}
func (f *realOps) Resume(p []uint32) {
	f.call("Resume")
	f.mu.Lock()
	f.resumed = append(f.resumed, p...)
	f.mu.Unlock()
}
func (f *realOps) KillTree(uint32) error                   { f.call("KillTree"); return nil }
func (f *realOps) Forensics(pid uint32, p *alerts.Process) { f.call("Forensics") }
func (f *realOps) BlockProgram(p string) error {
	f.call("BlockProgram")
	f.mu.Lock()
	f.blocked = append(f.blocked, p)
	f.mu.Unlock()
	return nil
}
func (f *realOps) CutProcesses([]uint32) (bool, error) { f.call("CutProcesses"); return true, nil }
func (f *realOps) Isolate() error                      { f.call("Isolate"); return nil }
func (f *realOps) DisableAdapters() ([]string, error)  { f.call("DisableAdapters"); return nil, nil }
func (f *realOps) SaveAlert(a *alerts.Alert) error {
	f.call("SaveAlert")
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := *a
	f.saved[a.ID] = &cp
	return nil
}
func (f *realOps) UpdateState(fn func(*config.State) error) error {
	f.call("UpdateState")
	f.stateMu.Lock() // (one at a time; fn may call back in)
	defer f.stateMu.Unlock()
	return fn(f.state)
}
func (f *realOps) NotifyDesktop(a *alerts.Alert) {
	f.call("NotifyDesktop")
	f.mu.Lock()
	f.told = append(f.told, a.ID)
	f.mu.Unlock()
}
func (f *realOps) RetireDecoy(string, string) { f.call("RetireDecoy") }
func (f *realOps) PendingTest() *TestRequest  { f.call("PendingTest"); return nil }
func (f *realOps) UserSession(uint32) bool    { f.call("UserSession"); return true }
func (f *realOps) IsSelf(img string) bool {
	f.call("IsSelf")
	// (Not the package tests' own folders, made inside this checkout, whose
	// path may name ABA: pkgDir.)
	return strings.Contains(img, "a-better-antivirus") && !strings.Contains(img, ".pkgtest-")
}
func (f *realOps) Elevated(uint32) bool { f.call("Elevated"); return false }
func (f *realOps) Hash(string) string   { f.call("Hash"); return "" }
func (f *realOps) CommandLine(pid uint32) string {
	f.call("CommandLine")
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cmds[pid]
}
func (f *realOps) InjectedCode(uint32) (string, bool) {
	f.call("InjectedCode")
	return "", false
}
func (f *realOps) SideLoaded(uint32, string, time.Duration) (string, string, string) {
	f.call("SideLoaded")
	return "", "", ""
}
func (f *realOps) Modules(uint32) ([]string, bool) { f.call("Modules"); return nil, true }
func (f *realOps) FileID(string) (string, bool)    { f.call("FileID"); return "", false }
func (f *realOps) Resolve(string, string, string, string) *hosted.Target {
	f.call("Resolve")
	return nil
}
func (f *realOps) Examine(string, safefile.Options) safefile.Facts {
	f.call("Examine")
	return safefile.Facts{}
}
func (f *realOps) Hold([]uint32) { f.call("Hold") }
func (f *realOps) Ancestors(pid uint32) []procinfo.Ancestor {
	f.call("Ancestors")
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.parents[pid]
}
func (f *realOps) Lineage(uint32, int64) []procinfo.Ancestor { f.call("Lineage"); return nil }
func (f *realOps) RecordedCommandLine(uint32, int64) string  { f.call("RecordedCommandLine"); return "" }
func (f *realOps) StartOf(uint32, time.Time) (int64, string) { f.call("StartOf"); return 0, "" }
func (f *realOps) Siblings(uint32) []procinfo.Ancestor       { f.call("Siblings"); return nil }
func (f *realOps) SuspendMore(uint32, []uint32) []uint32     { f.call("SuspendMore"); return nil }
func (f *realOps) RunningImage(string) []uint32              { f.call("RunningImage"); return nil }
func (f *realOps) ClearTest()                                { f.call("ClearTest") }
func (f *realOps) Offspring(uint32, int64) []Offspring {
	f.call("Offspring")
	return nil
}
func (f *realOps) Logf(format string, a ...any) {
	f.mu.Lock()
	f.logs = append(f.logs, fmt.Sprintf(format, a...))
	f.mu.Unlock()
}
func (f *realOps) VisibleWindow([]uint32) (bool, bool)      { f.call("VisibleWindow"); return false, false }
func (f *realOps) HandleHolders([]uint32) []procinfo.Holder { f.call("HandleHolders"); return nil }
func (f *realOps) Browser(uint32, string) (*procinfo.BrowserInstance, error) {
	f.call("Browser")
	return nil, procinfo.ErrUnsupported
}
func (f *realOps) SuspendTreeSparing(uint32, func(uint32, string) bool) []uint32 {
	f.call("SuspendTreeSparing")
	return nil
}

func (f *realOps) frozen(pid uint32) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, p := range f.suspended {
		if p == pid {
			n++
		}
	}
	for _, p := range f.resumed {
		if p == pid {
			n--
		}
	}
	return n > 0
}

func (f *realOps) alerts() []*alerts.Alert {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*alerts.Alert
	for _, a := range f.saved {
		out = append(out, a)
	}
	return out
}

func alertWords(as []*alerts.Alert) string {
	var out []string
	for _, a := range as {
		out = append(out, fmt.Sprintf("%s [%s] %q", a.Title, a.Tier, a.Verdict.Reasons))
	}
	return strings.Join(out, "; ")
}

// realUser is a person's folders on this system.
func realUser() config.UserInfo {
	switch runtime.GOOS {
	case "windows":
		return config.UserInfo{Profile: `C:\Users\bob`, Desktop: `C:\Users\bob\Desktop`, Documents: `C:\Users\bob\Documents`,
			Downloads: `C:\Users\bob\Downloads`, LocalAppData: `C:\Users\bob\AppData\Local`, RoamingAppData: `C:\Users\bob\AppData\Roaming`}
	case "darwin":
		return config.UserInfo{Profile: "/Users/bob", Desktop: "/Users/bob/Desktop", Documents: "/Users/bob/Documents",
			Downloads: "/Users/bob/Downloads", LocalAppData: "/Users/bob/Library/Application Support", RoamingAppData: "/Users/bob/Library/Application Support"}
	}
	return config.UserInfo{Profile: "/home/bob", Desktop: "/home/bob/Desktop", Documents: "/home/bob/Documents",
		Downloads: "/home/bob/Downloads", LocalAppData: "/home/bob/.local/share", RoamingAppData: "/home/bob/.config"}
}

// realEngine is an engine with "Protect my real data" at its stricter
// level, every read (on) or switched off (not on), and the real Chrome
// store (the one a bait profile would be planted in). realLevel: at level.
func realEngine(t *testing.T, on bool) (*Engine, *realOps, *config.Config) {
	t.Helper()
	if on {
		return realLevel(t, config.RealDataEvery)
	}
	return realLevel(t, config.RealDataOff)
}

func realLevel(t *testing.T, level string) (*Engine, *realOps, *config.Config) {
	t.Helper()
	ops := newRealOps()
	e := New(ops, 1)
	cfg := config.Default()
	cfg.User = realUser()
	if !cfg.SetRealDataLevel(level) {
		t.Fatalf("no level %q", level)
	}
	e.Configure(cfg, config.NewState())
	return e, ops, cfg
}

// chromeStore is the person's real Chrome, as the recorder would name it.
func chromeStore(t *testing.T) (baits.Store, baits.Spec) {
	t.Helper()
	s, ok := baits.ByID("chrome-profile")
	if !ok {
		t.Skip("no Chrome bait profile on this system")
	}
	for _, st := range baits.RealStores(realUser(), nil) {
		if st.ID == s.ID {
			return st, s
		}
	}
	t.Fatal("no real Chrome store")
	return baits.Store{}, s
}

// chromeRead is the program pid reading the real Chrome's saved passwords.
func chromeRead(t *testing.T, pid uint32, image string) *detect.Access {
	st, _ := chromeStore(t)
	return &detect.Access{Time: time.Now(), Op: detect.OpRead, PID: pid, Image: image,
		Path: filepath.Join(st.Root, "Default", "Login Data"), Real: &detect.RealStore{ID: st.ID, Name: st.Name, Kind: st.Kind}}
}

// downloaded is an unknown, unsigned program the person downloaded.
func downloaded() string {
	if runtime.GOOS == "windows" {
		return `C:\Users\bob\Downloads\FreeGame\game.exe`
	}
	return filepath.Join(realUser().Downloads, "FreeGame", "game")
}

func TestRealReadByAnUnknownProgramIsFrozenWithTheReason(t *testing.T) {
	e, ops, _ := realEngine(t, true)
	const pid = 424201
	ops.images[pid] = downloaded()
	e.HandleRealRead(chromeRead(t, pid, ops.images[pid]))

	if !ops.frozen(pid) {
		t.Fatalf("not frozen; calls: %v", ops.calls)
	}
	as := ops.alerts()
	if len(as) != 1 {
		t.Fatalf("%d alerts", len(as))
	}
	a := as[0]
	if a.Tier != config.TierCritical || a.Verdict.RealData == nil || a.Verdict.RealData.App != "Chrome" || a.Verdict.RealData.Kind != baits.StoreBrowser {
		t.Fatalf("verdict: %+v", a.Verdict)
	}
	want := "It read your real Chrome passwords and cookies. Protect my real data is set to every read, so ABA froze it. It read them first: if you don't know this program, change those passwords"
	if a.Summary != want || a.Verdict.Reasons[0] != want {
		t.Errorf("summary %q\nreasons %q", a.Summary, a.Verdict.Reasons)
	}
	if !strings.Contains(a.Title, "read your real Chrome passwords and cookies") {
		t.Errorf("title %q", a.Title)
	}
	if len(a.Baits) != 1 || a.Baits[0].ID != RealData || a.Baits[0].Name != "your Chrome" {
		t.Errorf("hits %+v", a.Baits)
	}
	if !a.Did(config.ActionFreeze) || !a.Did(config.ActionBlockProgram) {
		t.Errorf("actions %+v", a.Actions)
	}
	if len(ops.told) != 1 {
		t.Errorf("told %d times", len(ops.told))
	}
}

// With the switch off, a read of real data asks nothing of the system and
// changes nothing: no look at the program, no freeze, no alert.
func TestRealReadWithTheSwitchOffDoesNothingAtAll(t *testing.T) {
	e, ops, _ := realEngine(t, false)
	const pid = 424202
	ops.images[pid] = downloaded()
	if e.RealGuardOn() {
		t.Fatal("on")
	}
	e.HandleRealRead(chromeRead(t, pid, ops.images[pid]))
	if len(ops.calls) != 0 || len(ops.alerts()) != 0 {
		t.Fatalf("calls %v, alerts %d", ops.calls, len(ops.alerts()))
	}
	// And a bait read is what it always was (the switch adds nothing to it).
	if oa := chromeRead(t, pid, ops.images[pid]); oa.Real != nil {
		oa.Real = nil
		e.HandleAccess(oa) // not a bait path: ignored as before
		if len(ops.alerts()) != 0 {
			t.Fatal("a non-bait read made an alert")
		}
	}
}

// The switch turned off again: the next read is let go untouched.
func TestRealReadSwitchedOffAgain(t *testing.T) {
	e, ops, cfg := realEngine(t, true)
	off := *cfg
	off.SetRealDataLevel(config.RealDataOff)
	e.Configure(&off, config.NewState())
	const pid = 424203
	ops.images[pid] = downloaded()
	e.HandleRealRead(chromeRead(t, pid, ops.images[pid]))
	if len(ops.calls) != 0 {
		t.Fatalf("calls %v", ops.calls)
	}
}

// The browser reading its own saved passwords: its own program, where it
// installs, signed by its publisher. Never judged, and never even frozen
// for a moment while ABA looks.
func TestRealReadByTheOwningBrowserIsLeftAlone(t *testing.T) {
	e, ops, cfg := realEngine(t, true)
	_, spec := chromeStore(t)
	dirs := baits.OwnerDirs(spec, cfg.User)
	if len(dirs) == 0 || len(spec.OwnerExes) == 0 {
		t.Skip("no install folder known for Chrome here")
	}
	img := filepath.Join(dirs[0], spec.OwnerExes[0])
	const pid = 424204
	ops.images[pid] = img
	ops.sigs[img] = provenance.Result{Valid: true, Signer: "Google LLC"}
	switch runtime.GOOS {
	case "linux":
		ops.sigs[img] = provenance.Result{Valid: true, Signer: spec.Signer}
	case "darwin":
		// (As macOS names a Developer ID: its team is what the bait asks
		// for, candidate 4's maker check. combine-e.)
		ops.sigs[img] = provenance.Result{Valid: true, Signer: "Google LLC " + spec.Signer}
	}
	e.HandleRealRead(chromeRead(t, pid, img))
	if len(ops.suspended) != 0 || len(ops.alerts()) != 0 {
		t.Fatalf("suspended %v, alerts %d", ops.suspended, len(ops.alerts()))
	}
	// A copy of the browser's program somewhere else, not signed: judged.
	fake := filepath.Join(filepath.Dir(downloaded()), spec.OwnerExes[0])
	ops.images[pid+1] = fake
	e.HandleRealRead(chromeRead(t, pid+1, fake))
	if !ops.frozen(pid + 1) {
		t.Fatalf("a fake %s in Downloads wasn't frozen", spec.OwnerExes[0])
	}
}

// installed puts a program at path the way an installer would, where the
// classifier looks at the real file (Linux: a root-only folder; it needs
// root, as in the Docker run). macOS's classifier checks real signatures:
// those cases are for the Mac VM pass.
func installed(t *testing.T, path string) {
	t.Helper()
	switch runtime.GOOS {
	case "darwin":
		t.Skip("macOS checks the real file's signature: Mac VM pass")
	case "linux":
		if os.Geteuid() != 0 {
			t.Skip("needs root to put a program in a root-only folder (run it in Docker)")
		}
		if _, err := os.Stat(path); err == nil {
			return
		}
		b, err := os.ReadFile("/bin/true")
		if err != nil {
			t.Skip(err)
		}
		os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, b, 0o755); err != nil {
			t.Skip(err)
		}
		t.Cleanup(func() { os.Remove(path) })
		// (Installed long ago, as the software these tests stand for is:
		// one that arrived a moment ago with nothing to vouch for it isn't
		// installed software, see classify's installed.go.)
		t.Cleanup(classify.ArrivedLongAgo(path))
	}
}

// signedInstalled is a signed program installed the system's usual way.
func signedInstalled(name string) (string, provenance.Result) {
	switch runtime.GOOS {
	case "windows":
		return `C:\Program Files\` + name + `\` + strings.ToLower(name) + ".exe", provenance.Result{Valid: true, Signer: name + " Ltd"}
	case "darwin":
		return "/Applications/" + name + ".app/Contents/MacOS/" + name, provenance.Result{Valid: true, Signer: "Developer ID Application: " + name + " Ltd (ABCDE12345)"}
	}
	return "/usr/local/bin/" + strings.ToLower(name), provenance.Result{Valid: true, Signer: strings.ToLower(name)}
}

// Who is never frozen for reading your real Chrome: a signed backup tool,
// another browser importing it, a program you trusted, a security product.
func TestRealReadNeverFreezesInstalledSoftwareOrTrusted(t *testing.T) {
	ff, ok := baits.ByID("firefox-profile")
	cases := []struct {
		name  string
		image string
		sig   provenance.Result
		rule  *config.IgnoreRule
	}{}
	img, sig := signedInstalled("AcmeBackup")
	cases = append(cases, struct {
		name  string
		image string
		sig   provenance.Result
		rule  *config.IgnoreRule
	}{"a signed backup tool", img, sig, nil})
	if ok {
		if dirs := baits.OwnerDirs(ff, realUser()); len(dirs) > 0 && len(ff.OwnerExes) > 0 {
			exe := ff.OwnerExes[len(ff.OwnerExes)-1]
			if runtime.GOOS != "windows" {
				exe = ff.OwnerExes[0]
			}
			fimg := filepath.Join(dirs[0], exe)
			fsig := provenance.Result{Valid: true, Signer: "Mozilla Corporation"}
			if runtime.GOOS == "linux" {
				fsig.Signer = ff.Signer
			}
			cases = append(cases, struct {
				name  string
				image string
				sig   provenance.Result
				rule  *config.IgnoreRule
			}{"Firefox importing from Chrome", fimg, fsig, nil})
		}
	}
	cases = append(cases, struct {
		name  string
		image string
		sig   provenance.Result
		rule  *config.IgnoreRule
	}{"a program you trusted", downloaded(), provenance.Result{}, &config.IgnoreRule{Path: downloaded()}})
	av, avSig := signedInstalled("Scanner")
	avSig.Signer = "ESET, spol. s r.o."
	cases = append(cases, struct {
		name  string
		image string
		sig   provenance.Result
		rule  *config.IgnoreRule
	}{"a security product", av, avSig, nil})

	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.rule == nil {
				installed(t, c.image)
			}
			e, ops, cfg := realEngine(t, true)
			if c.rule != nil {
				cfg.Ignore = append(cfg.Ignore, *c.rule)
				e.Configure(cfg, config.NewState())
			}
			pid := uint32(424300 + i)
			ops.images[pid] = c.image
			if c.sig.Valid {
				ops.sigs[c.image] = c.sig
			}
			e.HandleRealRead(chromeRead(t, pid, c.image))
			if ops.frozen(pid) || len(ops.blocked) > 0 {
				t.Fatalf("frozen or cut off: %s", alertWords(ops.alerts()))
			}
			for _, a := range ops.alerts() {
				if len(a.Actions) > 0 || a.Tier == config.TierCritical {
					t.Fatalf("acted on: %s %+v", a.Title, a.Actions)
				}
				t.Logf("told: %s", a.Title)
			}
		})
	}
}

// Even at the strictest level, a warning about real data never freezes.
func TestRealReadWarningNeverFreezesEvenWhenStrict(t *testing.T) {
	e, ops, cfg := realEngine(t, true)
	cfg.ApplyPreset("strict")
	e.Configure(cfg, config.NewState())
	// (Signed and installed. Round 3: signed in a folder you can write to
	// is held at its first login store, so not this test's case.)
	img, sig := signedInstalled("AcmeBackup")
	installed(t, img)
	const pid = 424401
	ops.images[pid] = img
	ops.sigs[img] = sig
	e.HandleRealRead(chromeRead(t, pid, img))
	if ops.frozen(pid) || len(ops.blocked) > 0 {
		t.Fatalf("frozen: %s", alertWords(ops.alerts()))
	}
}

// Trusting a program from its real-data alert: it's never judged on your
// real data again (a new run of it, another of your stores).
func TestRealReadTrustOnceNeverAgain(t *testing.T) {
	e, ops, cfg := realEngine(t, true)
	const pid = 424501
	img := downloaded()
	ops.images[pid] = img
	e.HandleRealRead(chromeRead(t, pid, img))
	as := ops.alerts()
	if len(as) != 1 || !ops.frozen(pid) {
		t.Fatalf("first read: %d alerts", len(as))
	}
	// (its program's details are looked up after the alert, in the
	// background, and saved again (how it got here): wait for that, or the
	// save lands on the next test's Ops and reads as "asked again")
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if as = ops.alerts(); len(as) == 1 && as[0].Process != nil && as[0].Process.Arrival != nil {
			break
		}
	}
	a := as[0]
	a.Process.SHA256 = strings.Repeat("ab", 32)
	rule, why := trust.Rule(a)
	if why != "" {
		t.Fatalf("can't trust: %s", why)
	}
	if len(rule.Baits) != 1 || rule.Baits[0] != RealData {
		t.Fatalf("rule covers %v", rule.Baits)
	}
	cfg.Ignore = append(cfg.Ignore, rule)
	e.Configure(cfg, config.NewState())

	ops2 := newRealOps()
	e.Ops = ops2
	ops2.images[pid+1] = img
	e.classifier.Hash = func(string) string { return strings.Repeat("ab", 32) }
	e.HandleRealRead(chromeRead(t, pid+1, img))
	// (another store of yours too: the rule is for all your real data)
	oa := chromeRead(t, pid+1, img)
	oa.Real.ID, oa.Real.Name, oa.Real.Kind = "telegram", "your Telegram Desktop session", baits.StoreSession
	e.HandleRealRead(oa)
	if ops2.frozen(pid+1) || len(ops2.alerts()) != 0 {
		t.Fatalf("asked again: %v", ops2.alerts())
	}
	// It never covers a bait.
	if rule.CoversBait("chrome-profile") {
		t.Error("the rule covers a bait")
	}
}

// One look per process and store: the browser's thousands of opens a day
// cost a map look each, and a stealer's second file isn't a second alert.
func TestRealFirstOncePerProcessAndStore(t *testing.T) {
	e, _, _ := realEngine(t, true)
	if !e.RealFirst(7, "chrome-profile") || e.RealFirst(7, "chrome-profile") {
		t.Fatal("not once")
	}
	if !e.RealFirst(7, "telegram") || !e.RealFirst(8, "chrome-profile") {
		t.Fatal("another store or process wasn't looked at")
	}
}

// What's guarded: browsers, wallets, chat logins, the system's password
// store; never developer keys or other apps' files.
func TestRealGuardedStores(t *testing.T) {
	for _, c := range []struct {
		st   baits.Store
		want bool
	}{
		{baits.Store{ID: "chrome-profile", Kind: baits.StoreBrowser}, true},
		{baits.Store{ID: "exodus", Kind: baits.StoreWallet}, true},
		{baits.Store{ID: "discord", Kind: baits.StoreSession}, true},
		{baits.Store{ID: "keychain", Kind: baits.StoreKeys}, true},
		{baits.Store{ID: "credman", Kind: baits.StoreKeys}, true},
		{baits.Store{ID: "ssh", Kind: baits.StoreKeys}, false},
		{baits.Store{ID: "aws-keys", Kind: baits.StoreKeys}, false},
		{baits.Store{ID: "steam", Kind: baits.StoreApp}, false},
	} {
		if got := Guarded(c.st); got != c.want {
			t.Errorf("%s: %v", c.st.ID, got)
		}
	}
}

// An app that isn't installed has nothing to watch: none of its store's
// files exist, so no folder of it is watched and no read of it can come.
func TestRealStoresOfAppsNotInstalledHaveNothingToWatch(t *testing.T) {
	home := t.TempDir()
	u := config.UserInfo{Profile: home, Desktop: filepath.Join(home, "Desktop"), Documents: filepath.Join(home, "Documents"),
		Downloads: filepath.Join(home, "Downloads"), LocalAppData: filepath.Join(home, "local"), RoamingAppData: filepath.Join(home, "roaming")}
	n := 0
	for _, st := range baits.RealStores(u, nil) {
		if !Guarded(st) {
			continue
		}
		n++
		if f := st.Resolve(); len(f) != 0 {
			t.Errorf("%s: files %v", st.ID, f)
		}
	}
	if n == 0 {
		t.Fatal("no guarded stores at all")
	}
}

func TestRealApp(t *testing.T) {
	for in, want := range map[string]string{
		"your Chrome": "Chrome", "your Exodus wallet": "Exodus", "your Atomic Wallet": "Atomic",
		"your Telegram Desktop session": "Telegram", "your Discord token store": "Discord",
		"your Brave browser profile": "Brave", "your login keychain": "login keychain",
	} {
		if got := realApp(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}
