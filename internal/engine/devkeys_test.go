package engine

// Developer keys in "Protect my real data" (devkeys.go): a program from
// Downloads, a temporary or an untrusted folder going through three kinds
// of developer secrets at once (or two and an app's) is frozen; nothing
// else about developer keys changes. Runs on every system with that
// system's folders (Linux in Docker as root for the installed-software
// cases, like realspread_test.go).

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// devStores are the person's developer key stores here, one per kind, in
// the order a stealer would go: SSH, AWS, Google Cloud, then the rest.
func devStores(t *testing.T) map[string]baits.Store {
	t.Helper()
	out := map[string]baits.Store{}
	for _, st := range baits.RealStores(realUser(), nil) {
		if k := DevKind(st); k != "" {
			if _, ok := out[k]; !ok {
				out[k] = st
			}
		}
	}
	return out
}

// devRead is the program pid reading one file of st (as the service hands
// it on: Dev set).
func devRead(st baits.Store, pid uint32, image string, at time.Time) *detect.Access {
	oa := readOf(st, pid, image, at)
	oa.Real.Dev = DevKind(st)
	return oa
}

// devOps gives the fake system command lines, and ABA's record of what
// started what (rec: by pid).
type devOps struct {
	*realOps
	cmd map[uint32]string
	rec map[uint32][]procinfo.Ancestor
}

func (d *devOps) CommandLine(pid uint32) string { return d.cmd[pid] }
func (d *devOps) Lineage(pid uint32, _ int64) []procinfo.Ancestor {
	return d.rec[pid]
}

// Every system has all the kinds where they're kept there (Windows: not
// .npmrc or .pypirc, whose folder is the whole profile; Cargo stands for
// the registry tokens).
func TestDevKeyStoresOnEverySystem(t *testing.T) {
	got := devStores(t)
	want := []string{"ssh", "aws", "gcloud", "azure", "kube", "docker", "cargo", "git", "gpg"}
	for _, k := range want {
		if _, ok := got[k]; !ok {
			t.Errorf("no %s store here (%v)", k, got)
		}
	}
	u := realUser()
	gcloud := map[string]string{"windows": filepath.Join(u.RoamingAppData, "gcloud"), "darwin": filepath.Join(u.Profile, ".config", "gcloud"), "linux": filepath.Join(u.RoamingAppData, "gcloud")}[runtime.GOOS]
	if st := got["gcloud"]; st.Root != gcloud || !st.Matches(filepath.Join(gcloud, "application_default_credentials.json")) {
		t.Errorf("Google Cloud: %+v (want %s with every SDK's file)", st, gcloud)
	}
	if st := got["ssh"]; !st.Matches(filepath.Join(u.Profile, ".ssh", "id_ed25519")) || st.Matches(filepath.Join(u.Profile, ".ssh", "id_ed25519.pub")) {
		t.Errorf("SSH: %+v", st)
	}
	if st := got["kube"]; !st.Matches(filepath.Join(u.Profile, ".kube", "config")) {
		t.Errorf("Kubernetes: %+v", st)
	}
	// None of them is guarded on its own.
	for k, st := range got {
		if Guarded(st) {
			t.Errorf("%s is guarded alone", k)
		}
	}
	if runtime.GOOS != "windows" {
		var npm bool
		for _, st := range baits.RealStores(u, nil) {
			npm = npm || (DevKind(st) == "npm" && st.Matches(filepath.Join(u.Profile, ".npmrc")))
		}
		if !npm {
			t.Error("~/.npmrc isn't the npm token's store")
		}
		// (Three registries, three kinds: re-check 4.)
		if got["npm"].ID == got["pypi"].ID || got["pypi"].ID == got["cargo"].ID {
			t.Errorf("the registry tokens share a kind: %v %v %v", got["npm"], got["pypi"], got["cargo"])
		}
	}
}

// The real sample's way (2026-12-10): a program from Downloads reads SSH,
// AWS and Google Cloud keys within milliseconds. Frozen at the third kind,
// never at the first two, and the alert says what, how fast, and that
// they were read first.
func TestDevKeysBurstFromDownloadsIsFrozen(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	ds := devStores(t)
	const pid = 426101
	img := downloaded()
	ops.images[pid] = img
	now := time.Now()
	e.HandleRealRead(devRead(ds["ssh"], pid, img, now))
	e.HandleRealRead(devRead(ds["aws"], pid, img, now.Add(3*time.Millisecond)))
	if ops.frozen(pid) || len(ops.alerts()) != 0 {
		t.Fatalf("frozen at two kinds: %s", alertWords(ops.alerts()))
	}
	e.HandleRealRead(devRead(ds["gcloud"], pid, img, now.Add(8*time.Millisecond)))
	if !ops.frozen(pid) {
		t.Fatalf("not frozen at the third kind; calls %v", ops.calls)
	}
	as := ops.alerts()
	if len(as) != 1 {
		t.Fatalf("%d alerts", len(as))
	}
	a := as[0]
	m := a.Verdict.RealData
	if a.Tier != config.TierCritical || m == nil || m.Dev != "gcloud" || len(m.Also) != 2 || m.Also[0].Dev != "ssh" || m.Also[1].Dev != "aws" || m.From != "downloads" || m.Within != 8*time.Millisecond {
		t.Fatalf("verdict %+v (real %+v)", a.Verdict, m)
	}
	r := a.Verdict.Reasons[0]
	want := "It read your SSH keys, AWS keys and Google Cloud keys within a second. A program from your Downloads folder going through several kinds of developer keys at once is what a stealer does, so ABA froze it and cut its internet. It read them first: revoke each of them and make new ones"
	if r != want {
		t.Errorf("reason\n%q\nwant\n%q", r, want)
	}
	if !strings.Contains(a.Title, "your SSH keys, AWS keys and Google Cloud keys") {
		t.Errorf("title %q", a.Title)
	}
	if !a.Did(config.ActionFreeze) || !a.Did(config.ActionBlockProgram) {
		t.Errorf("actions %+v", a.Actions)
	}
}

// Two kinds and an app's secrets (a browser's): frozen too; two kinds
// alone aren't.
func TestDevKeysTwoKindsAndABrowser(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	ds := devStores(t)
	const pid = 426201
	img := downloaded()
	ops.images[pid] = img
	allowToday(e, img)
	now := time.Now()
	e.HandleRealRead(devRead(ds["ssh"], pid, img, now))
	e.HandleRealRead(devRead(ds["kube"], pid, img, now.Add(time.Second)))
	if ops.frozen(pid) {
		t.Fatal("frozen at two kinds")
	}
	e.HandleRealRead(chromeRead(t, pid, img))
	if !ops.frozen(pid) {
		t.Fatalf("not frozen at two kinds and Chrome; calls %v", ops.calls)
	}
	r := ops.alerts()[0].Verdict.Reasons[0]
	if !strings.HasPrefix(r, "It read your SSH keys and Kubernetes login and your real Chrome passwords and cookies within") {
		t.Errorf("reason %q", r)
	}
}

// What must stay quiet: reads of developer keys by everything that isn't a
// program from where stealers come from, or not enough of them: a quiet
// warning for the look at most. Round 3 (2026-12-14): going through a
// third kind in a day is held, one click, "Was this you?", whoever it is
// (held); the owners' own tools are never counted (devowner_test.go).
func TestDevKeysTheseReadersAreQuietOrOneClick(t *testing.T) {
	u := realUser()
	own := filepath.Join(u.Profile, "projects", "shop", "deploy")
	bin := filepath.Join(u.Profile, "bin", "backup-keys")
	if runtime.GOOS == "windows" {
		own, bin = own+".exe", bin+".exe"
	}
	type tc struct {
		name  string
		image string
		sig   provenance.Result
		kinds []string
		rule  bool
		apart time.Duration
		level string
		held  bool // (a third kind in a day: one click)
	}
	all := []string{"ssh", "aws", "gcloud", "azure", "kube", "docker", "cargo", "git", "gpg"}
	cases := []tc{
		{name: "a deploy script in a project folder: AWS and SSH", image: own, kinds: []string{"aws", "ssh"}},
		{name: "a tool of yours in your own folders, every kind", image: bin, kinds: all, held: true},
		{name: "a program from Downloads, one kind (a registry token)", image: downloaded(), kinds: []string{"cargo"}},
		{name: "a program from Downloads, two kinds", image: downloaded(), kinds: []string{"ssh", "aws"}},
		{name: "a program from Downloads, three kinds far apart", image: downloaded(), kinds: []string{"ssh", "aws", "gcloud"}, apart: realSpreadWindow + time.Second, held: true},
		{name: "a program from Downloads you trusted, every kind", image: downloaded(), kinds: all, rule: true},
		{name: "switched off, every kind", image: downloaded(), kinds: all, level: config.RealDataOff},
	}
	add := func(name, app string) {
		img, s := signedInstalled(app)
		cases = append(cases, tc{name: name, image: img, sig: s, kinds: all, held: true})
	}
	add("a backup tool sweeping your home folder", "AcmeBackup")
	add("a search indexer", "AcmeSearch")
	add("terraform", "Terraform")
	add("an IDE and its language server", "AcmeIDE")
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.sig.Valid {
				installed(t, c.image)
			}
			level := c.level
			if level == "" {
				level = config.RealDataStandard
			}
			e, ops, cfg := realLevel(t, level)
			if c.rule {
				cfg.Ignore = append(cfg.Ignore, config.IgnoreRule{Path: c.image})
				e.Configure(cfg, config.NewState())
			}
			ds := devStores(t)
			pid := uint32(426300 + i)
			ops.images[pid] = c.image
			if c.sig.Valid {
				ops.sigs[c.image] = c.sig
			}
			now := time.Now()
			gap := c.apart
			if gap == 0 {
				gap = time.Millisecond
			}
			for j, k := range c.kinds {
				e.HandleRealRead(devRead(ds[k], pid, c.image, now.Add(time.Duration(j)*gap)))
			}
			var crit []*alerts.Alert
			for _, a := range ops.alerts() {
				if a.Tier == config.TierCritical {
					crit = append(crit, a)
				}
			}
			switch {
			// (Held: "Was this you?", or for a reader nothing vouches for, the
			// stealer advice first, re-check 2.)
			case c.held && (len(crit) != 1 || crit[0].Verdict.Budget == nil || !(crit[0].Verdict.Budget.Clear || strings.Contains(strings.Join(crit[0].Verdict.Reasons, " "), "Was this you?"))):
				t.Fatalf("not one click at the third kind: frozen %v, alerts: %s", ops.frozen(pid), alertWords(ops.alerts()))
			case !c.held && (ops.frozen(pid) || len(ops.blocked) > 0 || len(crit) != 0 || len(ops.told) != 0):
				t.Fatalf("frozen %v, alerts: %s", ops.frozen(pid), alertWords(ops.alerts()))
			}
			if c.sig.Valid && !c.held {
				// And an app's secrets on top, which the backup tool reads
				// too: past its one look (developer keys, one unit), so one
				// click, "Was this you?" (round 2, 2026-12-14).
				e.HandleRealRead(chromeRead(t, pid, c.image))
				as := ops.alerts()
				if len(as) != 1 || as[0].Verdict.Budget == nil || !strings.Contains(strings.Join(as[0].Verdict.Reasons, " "), "Was this you?") {
					t.Fatalf("Chrome on top: frozen %v, alerts: %s", ops.frozen(pid), alertWords(as))
				}
			}
		})
	}
}

// At the stricter level, one read of developer keys is still nothing: only
// the burst counts for them.
func TestDevKeysEveryReadLevelStillNeedsTheBurst(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataEvery)
	ds := devStores(t)
	const pid = 426401
	img := downloaded()
	ops.images[pid] = img
	e.HandleRealRead(devRead(ds["ssh"], pid, img, time.Now()))
	if ops.frozen(pid) || len(ops.alerts()) != 0 {
		t.Fatalf("one SSH read at the every-read level: %s", alertWords(ops.alerts()))
	}
}

// Two stores of one kind are one kind (Linux's gcloud decoy folder and the
// developer keys' store; the AWS bait's folder and the AWS keys' store).
func TestDevKeysOneKindTwice(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	ds := devStores(t)
	const pid = 426501
	img := downloaded()
	ops.images[pid] = img
	now := time.Now()
	ssh := ds["ssh"]
	other := ssh
	other.ID = "ssh-again"
	e.HandleRealRead(devRead(ssh, pid, img, now))
	oa := devRead(other, pid, img, now.Add(time.Millisecond))
	oa.Real.Dev = "ssh"
	e.HandleRealRead(oa)
	e.HandleRealRead(devRead(ds["aws"], pid, img, now.Add(2*time.Millisecond)))
	if ops.frozen(pid) {
		t.Fatalf("SSH twice and AWS made three kinds: %s", alertWords(ops.alerts()))
	}
}

// A script host is judged by its script: node running a script from
// Downloads is from Downloads; node running one from a project folder
// isn't, nor node -e.
func TestDevFromScriptHost(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	u := realUser()
	node := "/usr/bin/node"
	q := "'"
	if runtime.GOOS == "windows" {
		node, q = `C:\Program Files\nodejs\node.exe`, `"`
	}
	if !classify.ScriptHost(filepath.Base(node)) {
		t.Skip("node isn't a script host here")
	}
	dl := filepath.Join(u.Downloads, "fast recon", "fast_recon_v6.js")
	proj := filepath.Join(u.Profile, "projects", "shop", "deploy.js")
	d := &devOps{realOps: ops, cmd: map[uint32]string{
		1: node + " " + q + dl + q,
		2: node + " --max-old-space-size=4096 " + q + dl + q,
		3: node + " " + proj,
		4: node + " -e " + q + "require('fs')" + q,
	}}
	e.Ops = d
	cls := e.classifier
	for pid, want := range map[uint32]string{1: "downloads", 2: "downloads", 3: "", 4: ""} {
		if got := e.devFrom(cls, &detect.Access{PID: pid}, node); got != want {
			t.Errorf("%s: %q, want %q", d.cmd[pid], got, want)
		}
	}
	tmp := "/tmp/x/run"
	if runtime.GOOS == "windows" {
		tmp = filepath.Join(u.LocalAppData, "Temp", "Rar$EXa1.234", "run.exe")
	}
	if got := e.devFrom(cls, &detect.Access{PID: 9}, tmp); got != "temp" {
		t.Errorf("%s: %q", tmp, got)
	}
	if runtime.GOOS == "darwin" {
		// (The data volume's name for Downloads is Downloads: paths.Plain.)
		fl := "/System/Volumes/Data" + filepath.Join(u.Downloads, "x", "run")
		if got := e.devFrom(cls, &detect.Access{PID: 9}, fl); got != "downloads" {
			t.Errorf("%s: %q", fl, got)
		}
	}
	// A program merely named like a script host, in Downloads: from
	// Downloads, with or without a script to run.
	named := filepath.Join(u.Downloads, filepath.Base(node))
	d.cmd[5], d.cmd[6] = q+named+q, q+named+q+" "+q+proj+q
	for _, pid := range []uint32{5, 6} {
		if got := e.devFrom(cls, &detect.Access{PID: pid}, named); got != "downloads" {
			t.Errorf("%s: %q, want downloads", d.cmd[pid], got)
		}
	}
}

func TestSplitArgsAndScriptArg(t *testing.T) {
	if runtime.GOOS == "windows" {
		if got := scriptArg(`"C:\Program Files\nodejs\node.exe" "C:\Users\bob\Downloads\a b\x.js" --go`); got != `C:\Users\bob\Downloads\a b\x.js` {
			t.Errorf("windows: %q", got)
		}
		if got := scriptArg(`cmd.exe /c C:\Users\bob\Downloads\x.bat`); got != `C:\Users\bob\Downloads\x.bat` {
			t.Errorf("cmd /c: %q", got)
		}
		return
	}
	if got := scriptArg(`node '/home/bob/Downloads/it'\''s here/x.js' --go`); got != "/home/bob/Downloads/it's here/x.js" {
		t.Errorf("quoted: %q", got)
	}
	if got := scriptArg(`python3 -c 'import os'`); got != "" {
		t.Errorf("-c: %q", got)
	}
	if got := scriptArg(`python3 run.py`); got != "" {
		t.Errorf("relative: %q", got)
	}
}
