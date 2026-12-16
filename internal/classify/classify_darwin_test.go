package classify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// proc is one made-up process.
type proc struct {
	parent uint32
	image  string
	args   []string
	cwd    string
	stdin  string
	tty    int
}

// world replaces the look at real processes with a made-up table. Apple's
// programs are the system's folders; programs under /Applications/Signed and
// in a "Signed" app anywhere carry a Developer ID; everything else is ad hoc.
// /usr, /bin, /System and /Library are root's.
func world(t *testing.T, procs map[uint32]proc) {
	t.Helper()
	old := view
	t.Cleanup(func() { view = old; traceCache = map[uint32]traced{}; workspaces.m = map[wsKey][]string{} })
	traceCache = map[uint32]traced{}
	workspaces.m = map[wsKey][]string{}
	rootOnly := func(p string) bool {
		for _, d := range []string{"/usr/", "/bin/", "/sbin/", "/System/", "/Library/"} {
			if strings.HasPrefix(p, d) {
				return true
			}
		}
		return false
	}
	view = procView{
		Parent: func(pid uint32) uint32 { return procs[pid].parent },
		Image:  func(pid uint32) string { return procs[pid].image },
		Args:   func(pid uint32) []string { return procs[pid].args },
		Cwd:    func(pid uint32) string { return procs[pid].cwd },
		Stdin:  func(pid uint32) string { return procs[pid].stdin },
		TTY:    func(pid uint32) int { return procs[pid].tty },
		Started: func(pid uint32) int64 {
			if _, ok := procs[pid]; ok {
				return int64(pid)
			}
			return 0
		},
		Verify: func(p string) provenance.Result {
			switch {
			case inSystem(p):
				return provenance.Result{Signed: true, Valid: true, Signer: provenance.AppleSigner}
			case strings.Contains(p, "/Signed"):
				return provenance.Result{Signed: true, Valid: true, Signer: "Good Developer (ABCDE12345)"}
			}
			return provenance.Result{Error: "ad-hoc signature (no developer)"}
		},
		RootOnly: rootOnly,
	}
}

const tty = "/dev/ttys003"

// A session: launchd (1) <- Terminal (10) <- interactive zsh (20).
func session() map[uint32]proc {
	return map[uint32]proc{
		1:  {image: "/sbin/launchd"},
		10: {parent: 1, image: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"},
		20: {parent: 10, image: "/bin/zsh", args: []string{"-zsh"}, stdin: tty, tty: 0x10000003},
	}
}

func verdict(pid uint32, image string) (Verdict, bool) {
	c := &Classifier{}
	v := c.Final(image, pid, Bait{ID: "x"}, view.Verify(image))
	return v, c.SweepExempt(image, pid, nil)
}

const dl = "/Users/a/Downloads/"

func TestDarwinOrigins(t *testing.T) {
	cases := []struct {
		name    string
		procs   map[uint32]proc // added to session()
		pid     uint32
		tier    config.Tier
		sweeps  bool
		ignored bool
		reason  string // must be in the first reason
	}{
		{name: "ad-hoc program from Downloads",
			procs: map[uint32]proc{30: {parent: 1, image: dl + "FreeGame"}},
			pid:   30, tier: config.TierCritical, reason: "no valid signature"},
		{name: "a stealer's shell one-liner",
			procs: map[uint32]proc{
				30: {parent: 1, image: dl + "FreeGame"},
				31: {parent: 30, image: "/bin/sh", args: []string{"sh", "-c", "cat ~/x"}},
				32: {parent: 31, image: "/bin/cat", args: []string{"cat", "x"}},
			},
			pid: 32, tier: config.TierCritical, reason: dl + "FreeGame"},
		{name: "an AppleScript piped into osascript",
			procs: map[uint32]proc{40: {parent: 1, image: "/usr/bin/osascript", args: []string{"osascript"}, stdin: ""}},
			pid:   40, tier: config.TierCritical, reason: "piped into it"},
		{name: "osascript running a script from Downloads",
			procs: map[uint32]proc{40: {parent: 1, image: "/usr/bin/osascript", args: []string{"osascript", "grab.scpt"}, cwd: "/Users/a/Downloads"}},
			pid:   40, tier: config.TierCritical, reason: "/Users/a/Downloads/grab.scpt"},
		{name: "python running a downloaded game",
			procs: map[uint32]proc{50: {parent: 20, image: "/usr/bin/python3", args: []string{"python3", dl + "game.py"}, stdin: tty, tty: 0x10000003}},
			pid:   50, tier: config.TierCritical, reason: "a script in a folder you can write to"},
		{name: "cat typed at a terminal",
			procs: map[uint32]proc{60: {parent: 20, image: "/bin/cat", args: []string{"cat", "x"}, stdin: tty, tty: 0x10000003}},
			pid:   60, tier: config.TierWarn, sweeps: true, reason: "run from a terminal"},
		// A terminal nobody sits at: one a launch agent's script or an
		// interpreter made for a shell (see heldTerminals).
		{name: "a shell on a terminal script made for a launch agent",
			procs: map[uint32]proc{
				100: {parent: 1, image: "/usr/bin/script", args: []string{"script", "-q", "/dev/null", "/bin/zsh"}},
				101: {parent: 100, image: "/bin/zsh", args: []string{"zsh"}, stdin: "/dev/ttys009", tty: 0x10000009},
				102: {parent: 101, image: "/bin/cat", args: []string{"cat", "x"}, tty: 0x10000009}},
			pid: 102, tier: config.TierWarn, reason: "in the background"},
		{name: "a shell on a terminal python's pty module made for a launch agent",
			procs: map[uint32]proc{
				110: {parent: 1, image: "/usr/bin/python3", args: []string{"python3", "-c", "import pty; pty.spawn('/bin/zsh')"}},
				111: {parent: 110, image: "/bin/zsh", args: []string{"zsh"}, stdin: "/dev/ttys010", tty: 0x1000000a},
				112: {parent: 111, image: "/bin/cat", args: []string{"cat", "x"}, tty: 0x1000000a}},
			pid: 112, tier: config.TierWarn},
		{name: "script typed at Terminal",
			procs: map[uint32]proc{
				120: {parent: 20, image: "/usr/bin/script", args: []string{"script"}, stdin: tty, tty: 0x10000003},
				121: {parent: 120, image: "/bin/zsh", args: []string{"zsh"}, stdin: "/dev/ttys011", tty: 0x1000000b},
				122: {parent: 121, image: "/bin/cat", args: []string{"cat", "x"}, tty: 0x1000000b}},
			pid: 122, tier: config.TierWarn, sweeps: true, reason: "run from a terminal"},
		{name: "Terminal's login, then zsh",
			procs: map[uint32]proc{
				130: {parent: 10, image: "/usr/bin/login", args: []string{"login", "-pf", "a"}, tty: 0x1000000c},
				131: {parent: 130, image: "/bin/zsh", args: []string{"-zsh"}, stdin: "/dev/ttys012", tty: 0x1000000c},
				132: {parent: 131, image: "/bin/cat", args: []string{"cat", "x"}, tty: 0x1000000c}},
			pid: 132, tier: config.TierWarn, sweeps: true, reason: "run from a terminal"},
		{name: "cat started in the background",
			procs: map[uint32]proc{60: {parent: 1, image: "/bin/cat", args: []string{"cat", "x"}}},
			pid:   60, tier: config.TierWarn, reason: "in the background"},
		{name: "osascript given a one-liner by a signed app",
			procs: map[uint32]proc{
				70: {parent: 1, image: "/Applications/Signed.app/Contents/MacOS/Signed"},
				71: {parent: 70, image: "/usr/bin/osascript", args: []string{"osascript", "-e", "tell app \"Finder\" to get name"}},
			},
			pid: 71, tier: config.TierWarn, reason: "isn't in a file"},
		{name: "a signed app in Applications",
			procs: map[uint32]proc{80: {parent: 1, image: "/Applications/Signed.app/Contents/MacOS/Signed"}},
			pid:   80, tier: config.TierInfo, reason: "installed program"},
		{name: "a signed app run from a disk image",
			procs: map[uint32]proc{80: {parent: 1, image: "/Volumes/Installer/Signed.app/Contents/MacOS/Signed"}},
			pid:   80, tier: config.TierWarn, reason: "where downloads land"},
		{name: "Spotlight",
			procs: map[uint32]proc{90: {parent: 1, image: "/System/Library/Frameworks/CoreServices.framework/Frameworks/Metadata.framework/Versions/A/Support/mdworker_shared"}},
			pid:   90, tier: config.TierInfo, sweeps: true, ignored: true, reason: "built-in"},
		{name: "a fake Spotlight worker",
			procs: map[uint32]proc{91: {parent: 1, image: "/Users/a/Library/mdworker_shared"}},
			pid:   91, tier: config.TierCritical},
		{name: "Finder",
			procs: map[uint32]proc{92: {parent: 1, image: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder"}},
			pid:   92, tier: config.TierInfo, sweeps: true, reason: "file manager"},
		{name: "an unsigned tool an administrator put in /usr/local",
			procs: map[uint32]proc{93: {parent: 1, image: "/usr/local/bin/sometool"}},
			pid:   93, tier: config.TierWarn, reason: "installed it by hand"},
		{name: "a script inside a signed app",
			procs: map[uint32]proc{
				70: {parent: 1, image: "/Applications/Signed.app/Contents/MacOS/Signed"},
				94: {parent: 70, image: "/bin/sh", args: []string{"sh", "/Applications/Signed.app/Contents/Resources/helper.sh"}},
			},
			pid: 94, tier: config.TierInfo},
		{name: "a shell reading piped commands from a stealer",
			procs: map[uint32]proc{
				95: {parent: 20, image: "/usr/bin/curl", args: []string{"curl", "https://x"}, stdin: tty, tty: 0x10000003},
				96: {parent: 20, image: "/bin/bash", args: []string{"bash"}, stdin: "", tty: 0x10000003},
				97: {parent: 96, image: "/bin/cp", args: []string{"cp", "x", "y"}, tty: 0x10000003},
			},
			pid: 97, tier: config.TierCritical, reason: "piped into it"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			procs := session()
			for k, v := range tc.procs {
				procs[k] = v
			}
			world(t, procs)
			v, sweeps := verdict(tc.pid, procs[tc.pid].image)
			noBudgetPass(t, tc.pid, procs[tc.pid].image, v)
			if v.Tier != tc.tier || sweeps != tc.sweeps || v.Ignored != tc.ignored {
				t.Errorf("tier %s sweeps %v ignored %v, want %s %v %v: %q", v.Tier, sweeps, v.Ignored, tc.tier, tc.sweeps, tc.ignored, v.Reasons)
			}
			if tc.reason != "" && (len(v.Reasons) == 0 || !strings.Contains(v.Reasons[0], tc.reason)) {
				t.Errorf("reason %q doesn't say %q", v.Reasons, tc.reason)
			}
		})
	}
}

func TestDarwinProtected(t *testing.T) {
	world(t, session())
	c := &Classifier{}
	if !c.ProtectedProcess("/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder") {
		t.Error("Finder isn't protected")
	}
	if c.ProtectedProcess(dl + "Finder") {
		t.Error("a program that calls itself Finder is protected")
	}
}

// iTerm2 is never frozen only when it is iTerm2's developer's; and a live
// process goes by the code it runs, not by the file now at its name.
func TestDarwinProtectedITerm2(t *testing.T) {
	const iterm = "/Applications/iTerm.app/Contents/MacOS/iTerm2"
	world(t, session())
	signer := ""
	base, baseRunning := view.Verify, view.Running
	t.Cleanup(func() { view.Verify, view.Running = base, baseRunning })
	view.Verify = func(p string) provenance.Result {
		if p == iterm {
			return provenance.Result{Signed: true, Valid: true, Signer: signer}
		}
		return base(p)
	}
	c := &Classifier{}
	for _, tc := range []struct {
		signer string
		want   bool
	}{
		{"George Nachman (H7V7XYVQ7D)", true},
		{"Someone Else (H7V7XYVQ7D)", true},
		{"George Nachman (ZZZZZ99999)", true}, // (the exact name: until a test Mac confirms the team)
		{"Cleaner Labs LLC (ZZZZZ99999)", false},
		{"George Nachman Tools (ZZZZZ99999)", false},
	} {
		signer = tc.signer
		if got := c.ProtectedProcess(iterm); got != tc.want {
			t.Errorf("iTerm2 signed by %q: protected %v, want %v", tc.signer, got, tc.want)
		}
	}
	signer = "George Nachman (H7V7XYVQ7D)"
	view.Running = func(pid uint32, image string) provenance.Result {
		return provenance.Result{Signed: true, Error: "runs other code than the file at its name"}
	}
	if !c.ProtectedProcess(iterm) {
		t.Fatal("the genuine file isn't protected")
	}
	if c.ProtectedRunning(4242, iterm) {
		t.Error("a process running other code than iTerm2's file is protected by that file")
	}
	if !c.ProtectedRunning(0, iterm) {
		t.Error("with no process known, the file should decide")
	}
}

func TestDarwinGlob(t *testing.T) {
	if !Glob("/Applications/Foo.app/**", "/applications/foo.app/Contents/MacOS/Foo") {
		t.Error("case")
	}
	if Glob("/Applications/*/Foo", "/Applications/a/b/Foo") {
		t.Error("* crossed a folder")
	}
	if g := GeneralizePath("/Applications/Foo.app/Contents/Versions/1.2.3/Foo"); g != "/Applications/Foo.app/Contents/Versions/*/Foo" {
		t.Error(g)
	}
}
