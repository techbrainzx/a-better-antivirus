package engine

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// A catch of a program the whole computer shares (the shell or tool a
// stealer's script ran in) never cuts that program's file off the internet:
// desktop-round-6 found blocking /bin/bash on a Mac closed the connections
// of every bash running. Unsigned programs, programs in your own folders and
// the browser you're using keep the old cut.
// windowsEnv gives the classifier Windows' usual folders (on Windows).
var windowsEnv = func(*classify.Classifier) {}

func TestSharedProgramIsNeverCutAsAWhole(t *testing.T) {
	cls := &classify.Classifier{}
	var system, tool, installed, script string
	vendor := provenance.Result{Signed: true, Valid: true, Signer: "Some Maker Inc."}
	osSig := vendor
	switch runtime.GOOS {
	case "windows":
		windowsEnv(cls)
		system, tool = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `C:\Windows\System32\curl.exe`
		installed, script = `C:\Program Files\Some\Some.exe`, `C:\Program Files\Python313\python.exe`
		osSig.Signer = "Microsoft Windows"
	case "darwin":
		system, tool = "/bin/bash", "/bin/cat"
		installed, script = "/Applications/Some.app/Contents/MacOS/Some", "/Applications/Python.app/Contents/MacOS/python3"
		osSig.Signer = "Apple" // (provenance.AppleSigner)
	default:
		// Linux goes by who can write to the folder, on this machine.
		system, tool = "/bin/sh", "/usr/bin/env"
		installed, script = "", ""
		osSig.Signer = "Debian package"
	}
	unsigned := provenance.Result{}
	rootOnly := "" // an unknown program only an administrator can change
	pyName := "/opt/x/bin/python3"
	if runtime.GOOS == "windows" {
		pyName = `C:\Program Files\x\python3.exe`
	}
	switch runtime.GOOS {
	case "linux":
		rootOnly = "/usr/bin/id"
	case "darwin":
		rootOnly = "/usr/local/libexec/unknown-tool"
	case "windows":
		rootOnly = `C:\Program Files\Unknown\tool.exe`
	}
	mine := filepath.Join(t.TempDir(), "grab")
	os.WriteFile(mine, []byte("x"), 0o755)
	if runtime.GOOS == "windows" {
		mine = `C:\Users\u\Downloads\grab.exe`
	}
	hosted := &alerts.Hosted{Kind: "script", Path: "/home/u/Downloads/grab.sh"}

	for _, c := range []struct {
		name   string
		image  string
		sig    provenance.Result
		hosted *alerts.Hosted
		keep   bool
		want   bool
		inUse  bool
	}{
		{"the system's shell", system, osSig, nil, false, true, false},
		{"the system's shell that ran a script", system, osSig, hosted, false, true, false},
		{"the system's tool a script ran", tool, osSig, hosted, false, true, false},
		{"a signed runtime installed for everyone", script, vendor, nil, false, true, false},
		{"a signed app installed for everyone, its own doing", installed, vendor, nil, false, false, false},
		{"a signed app installed for everyone that ran a script", installed, vendor, hosted, false, true, false},
		{"the browser you're using", system, osSig, nil, true, false, false},
		// (U06: on Linux "signed" is "a package owns it"; a program only root
		// can change, packaged or not (/usr/local/bin/python3, /opt), is
		// everyone's all the same. Elsewhere unsigned is never shared.)
		{"unsigned in the system's folder, nobody else using it", system, unsigned, nil, false, false, false},
		{"unsigned in the system's folder, another user using it (Linux)", system, unsigned, nil, false, runtime.GOOS == "linux", true},
		// (Round 3: an unknown program only root can change is shared only
		// when another user or a system service is using it, a fact the
		// caught chain can't make: not for a script it ran, not for its name.)
		{"unsigned, only root can change it, its own doing", rootOnly, unsigned, nil, false, false, false},
		{"unsigned, only root can change it, that ran a script", rootOnly, unsigned, hosted, false, false, false},
		{"unsigned, only root can change it, named python3", pyName, unsigned, hosted, false, false, false},
		{"unsigned, only root can change it, others using it now", rootOnly, unsigned, nil, false, runtime.GOOS == "linux", true},
		{"unsigned, in your own folders", mine, unsigned, hosted, false, false, false},
		{"signed but in your own folders", mine, vendor, nil, false, false, false},
		{"no program", "", osSig, nil, false, false, false},
	} {
		if c.image == "" && c.name != "no program" {
			continue // (no such place on this system)
		}
		inUse := c.inUse
		if got := sharedProgram(cls, c.image, c.sig, c.hosted, c.keep, func() bool { return inUse }); got != c.want {
			t.Errorf("%s (%s): shared = %v, want %v", c.name, c.image, got, c.want)
		}
	}
}

// U06 round 3, the re-checker's cases: who else runs it decides, on facts
// the caught chain can't make. A second copy of its own (same user, or one
// it started under another account) doesn't make it shared; a system
// service or another person running it does.
func TestUsedByOthers(t *testing.T) {
	uids := map[uint32]string{100: "1000", 101: "1000", 102: "1000", 200: "0", 300: "1001", 400: "0", 1: "0"}
	parents := map[uint32][]uint32{
		100: {50, 1},      // the caught reader, under the user's shell
		101: {100, 50, 1}, // a worker it started
		102: {1},          // a second copy of the user's own, started apart
		200: {1},          // a system service (systemd)
		300: {60, 1},      // another person's
		400: {100, 50, 1}, // a root copy the caught reader started (sudo)
		50:  {1},
	}
	uids[50] = "1000"
	uidOf := func(p uint32) string { return uids[p] }
	anc := func(p uint32) []uint32 { return parents[p] }
	for _, c := range []struct {
		name    string
		running []uint32
		want    bool
	}{
		{"only the caught chain", []uint32{100, 101}, false},
		{"a second copy as the same user", []uint32{100, 102}, false},
		{"a root copy the caught chain started", []uint32{100, 400}, false},
		{"a system service", []uint32{100, 200}, true},
		{"another person", []uint32{100, 300}, true},
	} {
		if got := usedByOthersFrom(c.running, []uint32{100}, "1000", uidOf, anc, nil); got != c.want {
			t.Errorf("%s: shared %v, want %v", c.name, got, c.want)
		}
	}
	if usedByOthersFrom([]uint32{200}, []uint32{100}, "", func(uint32) string { return "" }, anc, nil) {
		t.Error("whose it is unknown: shared on a guess")
	}
}

// U06 round 4 (10): a copy run as another account counts as someone
// else's only on facts the caught user can't make: not in a user namespace
// of its own, not a user number handed to the caught account for its
// containers (/etc/subuid); a system service's only when a package
// installed its unit, or ABA has known it to run for a week.
func TestOtherAccount(t *testing.T) {
	base := accountFacts{
		userNS: func(p uint32) string {
			if p == 300 {
				return "user:[4026532999]"
			}
			return "user:[4026531837]"
		},
		subIDs:    func(uid string) [][2]uint64 { return map[string][][2]uint64{"1000": {{100000, 65536}}}[uid] },
		service:   func(u string) bool { return u == "0" || u == "998" },
		unitOwned: func(p uint32) bool { return p == 400 },
		seenFor: func(img string) time.Duration {
			if img == "/opt/old/svc" {
				return 30 * 24 * time.Hour
			}
			return time.Hour
		},
	}
	for _, c := range []struct {
		name  string
		pid   uint32
		u     string
		image string
		want  bool
	}{
		{"another person", 200, "1001", "/opt/x/reader", true},
		{"a container the caught user made (its own user namespace)", 300, "1001", "/opt/x/reader", false},
		{"a user number handed to the caught user (subuid)", 200, "100001", "/opt/x/reader", false},
		{"a system service a package installed", 400, "0", "/opt/x/reader", true},
		{"a system service of a program ABA has known a month", 500, "0", "/opt/old/svc", true},
		{"a new system service nobody installed by package", 500, "0", "/opt/x/reader", false},
	} {
		if got := otherAccount(c.pid, c.u, "1000", c.image, base); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// sameUserOps: what sameUserCopies asks (who's running image, and when
// each started).
type sameUserOps struct {
	*copiesRuleOps
	ct map[uint32]int64
}

func (o *sameUserOps) CreateTime(p uint32) int64 { return o.ct[p] }

// U06 round 4 (11): the caught user's other processes of a spared
// runtime are cut only when they belong with the caught ones (the same
// unit or scope, the same terminal, or started after them), never the
// person's notebook or editor helpers running since before; an exited
// reader whose account can't be read doesn't make a guess.
func TestSameUserCopiesBelongWithTheCaught(t *testing.T) {
	const py = "/usr/local/bin/python3"
	o := &sameUserOps{copiesRuleOps: &copiesRuleOps{realOps: newRealOps(), running: map[string][]uint32{py: {100, 201, 202, 203, 204}}},
		ct: map[uint32]int64{100: 5000, 201: 1000, 202: 1000, 203: 6000, 204: 1000}}
	e := New(o, 1)
	defer func(f func(uint32) string) { procUID = f }(procUID)
	procUID = func(p uint32) string { return "1000" }
	defer func(f func(uint32) (string, int)) { procGroup = f }(procGroup)
	procGroup = func(p uint32) (string, int) {
		switch p {
		case 100, 202:
			return "/user.slice/user-1000.slice/user@1000.service/app.slice/vte-spawn-1.scope", 3
		case 204:
			return "", 3 // (the same terminal)
		}
		return "/user.slice/user-1000.slice/user@1000.service/app.slice/jupyter.service", 0
	}
	got := e.sameUserCopies(py, []uint32{100}, "1000")
	slices.Sort(got)
	if !slices.Equal(got, []uint32{202, 203, 204}) {
		t.Fatalf("cut %v, want the same scope's, the later one and the same terminal's (not the notebook, 201)", got)
	}
	procUID = func(uint32) string { return "" }
	if !e.accountUnknown([]uint32{100}, "") || e.accountUnknown([]uint32{100}, "1000") {
		t.Fatal("accountUnknown")
	}
}
